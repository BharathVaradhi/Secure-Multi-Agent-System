import type {
  AutonomousWorkflowRequest,
  AutonomousWorkflowResponse,
  EnvironmentServicesResponse,
  EvaluationSummaryResponse,
  ExperimentRunRequest,
  ExperimentRunResponse,
  ExperimentsListResponse,
  HealthResponse,
  MCPResourcesResponse,
  MCPToolsResponse,
  MessageTraceRecord,
  RAGSearchResponse,
  SecurityEventsResponse,
  SimulationRunResponse,
  SimulationScenariosResponse,
  ToolTraceRecord,
  WorkflowRequest,
  WorkflowResponse,
  WorkflowTraceRecord,
} from '@/types/api';

const DEFAULT_TIMEOUT_MS = 60_000;
const HEALTH_TIMEOUT_MS = 8_000;

/**
 * Empty base URL uses Vite's dev proxy (/api and /health -> http://127.0.0.1:8000).
 * Set VITE_API_BASE_URL when serving against a separate origin with CORS enabled.
 * Never store admin or LLM provider credentials in VITE_* variables.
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
      fallbackStatus === 401
        ? 'Administrator authentication is required.'
        : fallbackStatus === 403
          ? 'Access denied by administrator policy.'
          : fallbackStatus === 422
            ? 'Input was rejected by validation or security screening.'
            : fallbackStatus === 429
              ? 'Too many requests; rate limit exceeded.'
              : fallbackStatus >= 500
                ? 'The backend workflow could not be completed.'
                : 'Request failed.',
  };
}

function buildAdminHeaders(adminKey?: string): Record<string, string> {
  if (adminKey && adminKey.trim().length > 0) {
    return { 'X-Sentra-Admin-Key': adminKey.trim() };
  }
  return {};
}

async function fetchJson<T>(
  path: string,
  init: RequestInit & { timeoutMs?: number; isFormData?: boolean } = {},
): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: externalSignal, isFormData = false, ...rest } = init;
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
        ...(!isFormData && rest.body ? { 'Content-Type': 'application/json' } : {}),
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

export interface AutonomousWorkflowCallResult {
  response: AutonomousWorkflowResponse;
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
  if (payload.requested_tool) {
    body.requested_tool = payload.requested_tool;
    body.tool_arguments = payload.tool_arguments ?? {};
  }
  if (payload.approval_token) {
    body.approval_token = payload.approval_token;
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

export async function runAutonomousWorkflow(
  payload: AutonomousWorkflowRequest,
  signal?: AbortSignal,
): Promise<AutonomousWorkflowCallResult> {
  const body: AutonomousWorkflowRequest = {
    query: payload.query.trim(),
    max_iterations: payload.max_iterations ?? 5,
    max_tool_calls: payload.max_tool_calls ?? 3,
    timeout_seconds: payload.timeout_seconds ?? 30,
  };
  if (payload.context && payload.context.trim().length > 0) {
    body.context = payload.context.trim();
  }
  if (payload.request_id && payload.request_id.trim().length > 0) {
    body.request_id = payload.request_id.trim();
  }
  if (payload.approval_token && payload.approval_token.trim().length > 0) {
    body.approval_token = payload.approval_token.trim();
  }

  const timeoutMs = Math.max(DEFAULT_TIMEOUT_MS, (body.timeout_seconds ?? 30) * 1000 + 10_000);
  const startedAt = performance.now();
  const response = await fetchJson<AutonomousWorkflowResponse>('/api/v1/workflows/autonomous', {
    method: 'POST',
    body: JSON.stringify(body),
    timeoutMs,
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
  const response = await fetchJson<WorkflowResponse>('/api/v1/documents/workflow', {
    method: 'POST',
    body: form,
    isFormData: true,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    signal,
  });
  const durationMs = Math.round(performance.now() - startedAt);
  return { response, durationMs };
}

// --- Environment, MCP & RAG ---

export async function getEnvironmentServices(signal?: AbortSignal): Promise<EnvironmentServicesResponse> {
  return fetchJson<EnvironmentServicesResponse>('/api/v1/environment/services', { method: 'GET', signal });
}

export async function getMCPTools(signal?: AbortSignal): Promise<MCPToolsResponse> {
  return fetchJson<MCPToolsResponse>('/api/v1/mcp/tools', { method: 'GET', signal });
}

export async function getMCPResources(signal?: AbortSignal): Promise<MCPResourcesResponse> {
  return fetchJson<MCPResourcesResponse>('/api/v1/mcp/resources', { method: 'GET', signal });
}

export async function searchRAG(query: string, topK = 4, signal?: AbortSignal): Promise<RAGSearchResponse> {
  return fetchJson<RAGSearchResponse>('/api/v1/rag/search', {
    method: 'POST',
    body: JSON.stringify({ query, top_k: topK }),
    signal,
  });
}

// --- Admin-gated telemetry, simulation & evaluation (loopback-allowed in dev, optional runtime key) ---

export async function getSecurityEvents(
  params: { request_id?: string; threat_category?: string; limit?: number } = {},
  adminKey?: string,
  signal?: AbortSignal,
): Promise<SecurityEventsResponse> {
  const qs = new URLSearchParams();
  if (params.request_id) qs.set('request_id', params.request_id);
  if (params.threat_category) qs.set('threat_category', params.threat_category);
  qs.set('limit', String(params.limit ?? 50));
  return fetchJson<SecurityEventsResponse>(`/api/v1/security/events?${qs.toString()}`, {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getWorkflowTraces(
  limit = 25,
  adminKey?: string,
  signal?: AbortSignal,
): Promise<{ count: number; workflows: WorkflowTraceRecord[] }> {
  return fetchJson(`/api/v1/traces/workflows?limit=${limit}`, {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getMessageTraces(
  requestId?: string,
  limit = 50,
  adminKey?: string,
  signal?: AbortSignal,
): Promise<{ count: number; messages: MessageTraceRecord[] }> {
  const qs = new URLSearchParams({ limit: String(limit) });
  if (requestId) qs.set('request_id', requestId);
  return fetchJson(`/api/v1/traces/messages?${qs.toString()}`, {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getToolTraces(
  requestId?: string,
  limit = 50,
  adminKey?: string,
  signal?: AbortSignal,
): Promise<{ count: number; tool_executions: ToolTraceRecord[] }> {
  const qs = new URLSearchParams({ limit: String(limit) });
  if (requestId) qs.set('request_id', requestId);
  return fetchJson(`/api/v1/traces/tools?${qs.toString()}`, {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getSimulationScenarios(
  threatCategory?: string,
  signal?: AbortSignal,
): Promise<SimulationScenariosResponse> {
  const qs = threatCategory ? `?threat_category=${encodeURIComponent(threatCategory)}` : '';
  return fetchJson<SimulationScenariosResponse>(`/api/v1/attack-simulation/scenarios${qs}`, {
    method: 'GET',
    signal,
  });
}

export async function runAttackSimulation(
  params: { threat_category?: string; scenario_ids?: string[]; run_id?: string } = {},
  adminKey?: string,
  signal?: AbortSignal,
): Promise<SimulationRunResponse> {
  return fetchJson<SimulationRunResponse>('/api/v1/attack-simulation/run', {
    method: 'POST',
    body: JSON.stringify(params),
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function runFourModeExperiment(
  params: ExperimentRunRequest = {},
  adminKey?: string,
  signal?: AbortSignal,
): Promise<ExperimentRunResponse> {
  return fetchJson<ExperimentRunResponse>('/api/v1/experiments/run', {
    method: 'POST',
    body: JSON.stringify(params),
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getExperiments(
  limit = 100,
  adminKey?: string,
  signal?: AbortSignal,
): Promise<ExperimentsListResponse> {
  return fetchJson<ExperimentsListResponse>(`/api/v1/experiments?limit=${limit}`, {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}

export async function getEvaluationSummary(
  adminKey?: string,
  signal?: AbortSignal,
): Promise<EvaluationSummaryResponse> {
  return fetchJson<EvaluationSummaryResponse>('/api/v1/evaluation/summary', {
    method: 'GET',
    headers: buildAdminHeaders(adminKey),
    signal,
  });
}
