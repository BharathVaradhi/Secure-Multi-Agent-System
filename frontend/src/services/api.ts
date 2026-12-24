import type { HealthResponse, WorkflowRequest, WorkflowResponse } from '@/types/api';

const DEFAULT_TIMEOUT_MS = 60_000;
const HEALTH_TIMEOUT_MS = 8_000;

/**
 * Empty base URL uses Vite's dev proxy (/api and /health -> http://127.0.0.1:8000).
 * Set VITE_API_BASE_URL when serving against a separate origin with CORS enabled.
 */
export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');
export const DISPLAY_API_TARGET =
  import.meta.env.VITE_BACKEND_URL || 'http://127.0.0.1:8000';

export class ApiError extends Error {
  readonly status: number | null;
  readonly code: string;
  readonly isTimeout: boolean;
  readonly isNetworkError: boolean;

  constructor(
    message: string,
    options: {
      status?: number | null;
      code?: string;
      isTimeout?: boolean;
      isNetworkError?: boolean;
    } = {},
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = options.status ?? null;
    this.code = options.code ?? 'request_failed';
    this.isTimeout = Boolean(options.isTimeout);
    this.isNetworkError = Boolean(options.isNetworkError);
  }
}

function extractSafeError(payload: unknown, fallbackStatus: number): { code: string; message: string } {
  if (payload && typeof payload === 'object' && 'detail' in payload) {
    const detail = (payload as { detail: unknown }).detail;
    if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
      const obj = detail as Record<string, unknown>;
      const code = typeof obj.code === 'string' ? obj.code : `http_${fallbackStatus}`;
      const message =
        typeof obj.message === 'string' ? obj.message : 'Request could not be completed.';
      return { code, message };
    }
    if (Array.isArray(detail)) {
      return {
        code: 'validation_error',
        message: 'Request payload failed schema validation (HTTP 422).',
      };
    }
    if (typeof detail === 'string') {
      return { code: `http_${fallbackStatus}`, message: detail };
    }
  }
  return {
    code: `http_${fallbackStatus}`,
    message:
      fallbackStatus === 422
        ? 'Input was rejected by validation or security screening.'
        : fallbackStatus >= 500
          ? 'The backend workflow could not be completed.'
          : 'Request failed.',
  };
}

async function fetchJson<T>(
  path: string,
  init: RequestInit & { timeoutMs?: number } = {},
): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: externalSignal, ...rest } = init;
  const controller = new AbortController();
  let timedOut = false;

  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...rest,
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        ...(rest.body ? { 'Content-Type': 'application/json' } : {}),
        ...rest.headers,
      },
    });

    const contentType = response.headers.get('content-type') || '';
    const isJson = contentType.includes('application/json');
    const data: unknown = isJson ? await response.json().catch(() => null) : null;

    if (!response.ok) {
      const safe = extractSafeError(data, response.status);
      throw new ApiError(safe.message, {
        status: response.status,
        code: safe.code,
      });
    }

    if (data === null) {
      throw new ApiError('Backend returned an empty or non-JSON response.', {
        status: response.status,
        code: 'invalid_response',
      });
    }

    return data as T;
  } catch (error) {
    if (error instanceof ApiError) {
      throw error;
    }
    if (timedOut) {
      throw new ApiError(
        `Request timed out after ${Math.round(timeoutMs / 1000)} seconds. Check whether the backend and configured LLM provider are responding.`,
        { code: 'timeout', isTimeout: true },
      );
    }
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ApiError('Request was cancelled.', { code: 'cancelled' });
    }
    throw new ApiError(
      'Unable to reach the FastAPI backend. Ensure it is running on http://127.0.0.1:8000.',
      { code: 'network_error', isNetworkError: true },
    );
  } finally {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return fetchJson<HealthResponse>('/health', {
    method: 'GET',
    timeoutMs: HEALTH_TIMEOUT_MS,
    signal,
  });
}

export interface WorkflowCallResult {
  response: WorkflowResponse;
  durationMs: number;
}

export async function runWorkflow(
  payload: WorkflowRequest,
  signal?: AbortSignal,
): Promise<WorkflowCallResult> {
  const body: WorkflowRequest = {
    query: payload.query.trim(),
  };
  if (payload.context && payload.context.trim().length > 0) {
    body.context = payload.context.trim();
  }
  if (payload.request_id && payload.request_id.trim().length > 0) {
    body.request_id = payload.request_id.trim();
  }
  if (payload.test_mode) {
    body.test_mode = payload.test_mode;
  }

  const startedAt = performance.now();
  const response = await fetchJson<WorkflowResponse>('/api/v1/workflows', {
    method: 'POST',
    body: JSON.stringify(body),
    timeoutMs: DEFAULT_TIMEOUT_MS,
    signal,
  });
  const durationMs = Math.round(performance.now() - startedAt);

  return { response, durationMs };
}

export async function runDocumentWorkflow(
  payload: WorkflowRequest & { file: File },
  signal?: AbortSignal,
): Promise<WorkflowCallResult> {
  const form = new FormData();
  form.append('query', payload.query.trim());
  if (payload.context && payload.context.trim().length > 0) {
    form.append('context', payload.context.trim());
  }
  if (payload.request_id && payload.request_id.trim().length > 0) {
    form.append('request_id', payload.request_id.trim());
  }
  form.append('file', payload.file);

  const startedAt = performance.now();
  const res = await fetch(`${API_BASE_URL}/api/v1/documents/workflow`, {
    method: 'POST',
    body: form,
    signal,
  });
  const data = (await res.json().catch(() => null)) as WorkflowResponse | null;
  if (!res.ok || !data) {
    throw new ApiError('Uploaded document workflow could not be completed.', {
      status: res.status,
      code: `http_${res.status}`,
    });
  }
  const durationMs = Math.round(performance.now() - startedAt);
  return { response: data, durationMs };
}
