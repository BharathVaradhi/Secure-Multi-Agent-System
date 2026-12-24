import { AlertOctagon, RotateCcw } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import type { AgentError } from '@/types/api';
import { ApiError } from '@/services/api';

export function WorkflowErrorsPanel({
  agentErrors,
  apiError,
}: {
  agentErrors: AgentError[];
  apiError: ApiError | null;
}) {
  if (!apiError && agentErrors.length === 0) return null;

  return (
    <div
      role="alert"
      className="rounded-md border border-status-error-border bg-status-error-bg/60 p-4 space-y-3"
    >
      <div className="flex items-center gap-2 text-status-error">
        <AlertOctagon className="h-4 w-4 shrink-0" />
        <h3 className="text-sm font-semibold">
          {apiError ? 'Request Blocked or Failed' : 'Workflow Stage Error'}
        </h3>
      </div>

      {apiError && (
        <div className="rounded border border-status-error-border/70 bg-bg-surface/80 p-3.5 text-xs space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="error" className="font-mono">
              code: {apiError.code}
            </Badge>
            {apiError.status !== null && (
              <Badge variant="default" className="font-mono">
                HTTP {apiError.status}
              </Badge>
            )}
            {apiError.isTimeout && <Badge variant="warning">Timeout</Badge>}
            {apiError.isNetworkError && <Badge variant="warning">Connection Error</Badge>}
          </div>
          <p className="text-sm text-text-primary leading-relaxed">{apiError.message}</p>
        </div>
      )}

      {agentErrors.length > 0 && (
        <div className="space-y-2">
          {agentErrors.map((err, idx) => (
            <div
              key={`${err.stage}-${err.code}-${idx}`}
              className="rounded border border-status-error-border/70 bg-bg-surface/80 p-3.5 text-xs space-y-1.5"
            >
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="error" className="font-mono">
                  {err.code}
                </Badge>
                <Badge variant="default" className="font-mono">
                  stage: {err.stage}
                </Badge>
                {err.retryable && (
                  <Badge variant="warning">
                    <RotateCcw className="h-3 w-3" />
                    retryable
                  </Badge>
                )}
              </div>
              <p className="text-sm text-text-primary leading-relaxed">{err.message}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
