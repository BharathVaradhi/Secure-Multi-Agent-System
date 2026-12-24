import { Ban, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { WorkflowResponse } from '@/types/api';

export function SecurityDecisionPanel({ response }: { response: WorkflowResponse }) {
  const isBlocked = response.status === 'blocked' || response.security_decision === 'deny';
  const event = response.security_event ?? null;

  if (!response.security_decision && !event && !isBlocked) {
    return null;
  }

  return (
    <Card
      className={
        isBlocked
          ? 'border-status-error-border bg-status-error-bg/35'
          : 'border-status-success-border bg-status-success-bg/25'
      }
    >
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2">
            {isBlocked ? (
              <ShieldAlert className="h-4 w-4 text-status-error" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-status-success" />
            )}
            Mid-Workflow Security Enforcement Decision
          </CardTitle>
          <CardDescription>
            Policy-gated inspection executed between Retrieval Agent and Analysis Agent.
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={isBlocked ? 'error' : 'success'} className="font-mono uppercase">
            decision: {response.security_decision ?? (isBlocked ? 'deny' : 'allow')}
          </Badge>
          {event?.policy_outcome && (
            <Badge variant={isBlocked ? 'error' : 'default'} className="font-mono">
              PEP/PDP: {event.policy_outcome}
            </Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4 text-xs">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-md border border-border-default bg-bg-surface/85 p-3">
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Last Completed Stage
            </p>
            <p className="mt-1 flex items-center gap-1.5 font-medium text-text-primary">
              <CheckCircle2 className="h-3.5 w-3.5 text-status-success shrink-0" />
              <span>{response.last_completed_stage ?? event?.last_completed_stage ?? '—'}</span>
            </p>
          </div>

          <div className="rounded-md border border-border-default bg-bg-surface/85 p-3">
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Blocking Component
            </p>
            <p className="mt-1 font-medium text-text-primary">
              {response.blocking_component ?? event?.blocking_component ?? 'None (allowed)'}
            </p>
          </div>

          <div className="rounded-md border border-border-default bg-bg-surface/85 p-3">
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Blocked Stage
            </p>
            <p className="mt-1 flex items-center gap-1.5 font-medium text-text-primary">
              {isBlocked ? (
                <Ban className="h-3.5 w-3.5 text-status-error shrink-0" />
              ) : null}
              <span>{response.blocked_stage ?? event?.blocked_stage ?? 'None'}</span>
            </p>
          </div>

          <div className="rounded-md border border-border-default bg-bg-surface/85 p-3">
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Policy ID
            </p>
            <p className="mt-1 font-mono text-text-primary">
              {event?.policy_id ?? 'phase2.1.rbac.v1'}
            </p>
          </div>
        </div>

        {(response.reason || event?.reason) && (
          <div className="rounded-md border border-border-default bg-bg-surface/80 px-3.5 py-2.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Reason:{' '}
            </span>
            <span className="text-text-primary">{response.reason ?? event?.reason}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          {((response.not_executed && response.not_executed.length > 0) ||
            (event?.not_executed && event.not_executed.length > 0)) && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                Not Executed:
              </span>
              {(response.not_executed?.length ? response.not_executed : event?.not_executed ?? []).map(
                (stage) => (
                  <Badge key={stage} variant="neutral" className="font-mono">
                    {stage}
                  </Badge>
                ),
              )}
            </div>
          )}

          {event?.matched_rules && event.matched_rules.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                Matched Rules:
              </span>
              {event.matched_rules.map((rule) => (
                <Badge key={rule} variant="error" className="font-mono">
                  {rule}
                </Badge>
              ))}
            </div>
          )}

          {event?.evidence_ids && event.evidence_ids.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                Inspected Evidence:
              </span>
              {event.evidence_ids.map((id) => (
                <code
                  key={id}
                  className="rounded border border-border-strong bg-bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-text-secondary"
                >
                  {id}
                </code>
              ))}
            </div>
          )}
        </div>

        {response.security_events && response.security_events.length > 0 && (
          <div className="space-y-2 border-t border-border-subtle pt-3">
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              Security Events ({response.security_events.length})
            </p>
            <div className="space-y-1.5">
              {response.security_events.map((ev, idx) => {
                const dec = String(ev.security_decision ?? ev.decision ?? 'ALLOW').toUpperCase();
                const badgeVariant =
                  dec === 'DENY' ? 'error' : dec === 'FILTER' ? 'warning' : 'success';
                return (
                  <div
                    key={String(ev.event_id ?? idx)}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-border-subtle bg-bg-surface/80 px-3 py-2 text-[11px]"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={badgeVariant} className="font-mono text-[10px]">
                        {dec}
                      </Badge>
                      {typeof ev.threat_category === 'string' && (
                        <Badge variant="default" className="font-mono text-[10px]">
                          {ev.threat_category}
                        </Badge>
                      )}
                      <span className="font-mono text-text-secondary">
                        {String(ev.source_component ?? ev.blocking_component ?? 'Security')} →{' '}
                        {String(ev.destination_component ?? ev.blocked_stage ?? 'Workflow')}
                      </span>
                    </div>
                    <span className="text-text-muted truncate max-w-md">
                      {String(ev.reason ?? '')}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
