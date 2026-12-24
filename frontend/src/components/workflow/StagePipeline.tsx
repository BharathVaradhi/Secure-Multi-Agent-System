import { motion } from 'framer-motion';
import {
  Ban,
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  Database,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { cn } from '@/lib/utils';

export type StageVisualState =
  | 'waiting'
  | 'running'
  | 'completed'
  | 'failed'
  | 'blocked'
  | 'not_executed';

export interface StageItem {
  id: 'retrieval' | 'mid_workflow_security' | 'analysis' | 'action_proposal';
  title: string;
  role: string;
  description: string;
  state: StageVisualState;
  detail: string;
}

const ICONS = {
  retrieval: Database,
  mid_workflow_security: ShieldAlert,
  analysis: Sparkles,
  action_proposal: ShieldCheck,
};

function StateBadge({ state }: { state: StageVisualState }) {
  switch (state) {
    case 'waiting':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-text-muted">
          <CircleDashed className="h-3.5 w-3.5" />
          Waiting
        </span>
      );
    case 'running':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-status-info">
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
          Running
        </span>
      );
    case 'completed':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-status-success">
          <CheckCircle2 className="h-3.5 w-3.5" />
          Completed
        </span>
      );
    case 'failed':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-status-error">
          <XCircle className="h-3.5 w-3.5" />
          Failed
        </span>
      );
    case 'blocked':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-status-error">
          <ShieldAlert className="h-3.5 w-3.5" />
          Blocked
        </span>
      );
    case 'not_executed':
      return (
        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-text-muted">
          <Ban className="h-3.5 w-3.5" />
          Not Executed
        </span>
      );
  }
}

export function StagePipeline({
  stages,
  isAwaitingResponse,
  requestRejected,
}: {
  stages: StageItem[];
  isAwaitingResponse: boolean;
  requestRejected: boolean;
}) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-mono uppercase tracking-[0.12em] text-text-muted">
          Workflow Execution Trace
        </h2>
        <span className="text-[11px] text-text-muted">
          {isAwaitingResponse
            ? 'Awaiting single completed response from FastAPI (no stage streaming)'
            : 'States reflect validated backend response fields'}
        </span>
      </div>

      {requestRejected && (
        <div className="flex items-start gap-2.5 rounded-md border border-status-error-border bg-status-error-bg px-3.5 py-2.5 text-xs text-status-error">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Request was stopped at the FastAPI / Input Security Gateway boundary before any agent
            stage executed.
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr] xl:items-stretch">
        {stages.map((stage, idx) => {
          const Icon = ICONS[stage.id];
          return (
            <div key={stage.id} className="contents">
              <motion.div
                layout
                initial={{ opacity: 0.9, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25, delay: idx * 0.05 }}
                className={cn(
                  'relative flex flex-col justify-between rounded-md border p-4 transition-colors',
                  stage.state === 'completed' &&
                    'border-status-success-border bg-status-success-bg/40',
                  (stage.state === 'failed' || stage.state === 'blocked') &&
                    'border-status-error-border bg-status-error-bg/45',
                  stage.state === 'running' && 'border-status-info-border bg-status-info-bg/30',
                  stage.state === 'not_executed' &&
                    'border-dashed border-border-default bg-bg-surface/50 opacity-80',
                  stage.state === 'waiting' && 'border-border-default bg-bg-surface',
                )}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span
                        className={cn(
                          'flex h-7 w-7 shrink-0 items-center justify-center rounded border text-text-secondary',
                          stage.state === 'completed' &&
                            'border-status-success-border bg-status-success-bg text-status-success',
                          (stage.state === 'failed' || stage.state === 'blocked') &&
                            'border-status-error-border bg-status-error-bg text-status-error',
                          stage.state === 'running' &&
                            'border-status-info-border bg-status-info-bg text-status-info',
                          (stage.state === 'waiting' || stage.state === 'not_executed') &&
                            'border-border-default bg-bg-elevated',
                        )}
                      >
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0">
                        <p className="text-[10px] font-mono uppercase tracking-wider text-text-muted">
                          Stage {idx + 1} · {stage.role}
                        </p>
                        <h3 className="text-sm font-semibold leading-snug text-text-primary">
                          {stage.title}
                        </h3>
                      </div>
                    </div>
                  </div>
                  <p className="mt-2.5 text-xs leading-relaxed text-text-secondary">
                    {stage.description}
                  </p>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-border-subtle pt-2.5">
                  <StateBadge state={stage.state} />
                  <span className="truncate font-mono text-[10px] text-text-muted">
                    {stage.detail}
                  </span>
                </div>
              </motion.div>

              {idx < stages.length - 1 && (
                <div className="hidden xl:flex items-center justify-center text-text-muted">
                  <ChevronRight className="h-4 w-4" />
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
