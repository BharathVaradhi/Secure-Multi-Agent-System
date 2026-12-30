import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Database,
  RefreshCw,
  Server,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { AdminKeyPrompt } from '@/components/security/AdminKeyPrompt';
import {
  ApiError,
  getEnvironmentServices,
  getMCPResources,
  getMCPTools,
  getSecurityEvents,
  getToolTraces,
  getWorkflowTraces,
} from '@/services/api';
import { formatTimestamp } from '@/lib/utils';

export function LiveMonitoringSection() {
  const [adminKey, setAdminKey] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');

  const eventsQuery = useQuery({
    queryKey: ['security-events', categoryFilter, adminKey],
    queryFn: ({ signal }) =>
      getSecurityEvents(
        { threat_category: categoryFilter || undefined, limit: 50 },
        adminKey,
        signal,
      ),
    retry: false,
  });

  const servicesQuery = useQuery({
    queryKey: ['env-services'],
    queryFn: ({ signal }) => getEnvironmentServices(signal),
    retry: false,
  });

  const toolsQuery = useQuery({
    queryKey: ['mcp-tools'],
    queryFn: ({ signal }) => getMCPTools(signal),
    retry: false,
  });

  const resourcesQuery = useQuery({
    queryKey: ['mcp-resources'],
    queryFn: ({ signal }) => getMCPResources(signal),
    retry: false,
  });

  const tracesQuery = useQuery({
    queryKey: ['workflow-traces', adminKey],
    queryFn: ({ signal }) => getWorkflowTraces(15, adminKey, signal),
    retry: false,
  });

  const toolTracesQuery = useQuery({
    queryKey: ['tool-traces', adminKey],
    queryFn: ({ signal }) => getToolTraces(undefined, 20, adminKey, signal),
    retry: false,
  });

  const eventsErr = eventsQuery.error instanceof ApiError ? eventsQuery.error : null;
  const needsAdminAuth = eventsErr?.status === 401 || eventsErr?.status === 403;

  return (
    <div className="space-y-6">
      {/* Live SQLite Security Event History */}
      <Card>
        <CardHeader className="flex-col gap-3 sm:flex-row sm:items-center sm:justify-between space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-accent" />
              Live Security Event History
            </CardTitle>
            <CardDescription>
              Real records fetched from <code className="font-mono">GET /api/v1/security/events</code>{' '}
              (SQLite audit store).
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter by threat category"
              className="h-8 rounded-md border border-border-default bg-bg-base px-2.5 font-mono text-[11px] text-text-primary"
            >
              <option value="">All categories</option>
              {['LLM01', 'LLM02', 'LLM03', 'LLM06', 'LLM08', 'ASI01', 'ASI02', 'ASI03', 'ASI06', 'ASI07', 'NONE'].map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                eventsQuery.refetch();
                tracesQuery.refetch();
                toolTracesQuery.refetch();
              }}
              disabled={eventsQuery.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${eventsQuery.isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {needsAdminAuth && (
            <AdminKeyPrompt
              message={eventsErr?.message}
              adminKey={adminKey}
              onApplyKey={(key) => setAdminKey(key)}
            />
          )}

          {eventsQuery.isLoading && (
            <p className="text-xs text-text-muted py-4">Loading live security events…</p>
          )}

          {eventsQuery.isError && !needsAdminAuth && (
            <div className="rounded-md border border-status-error-border bg-status-error-bg/35 px-4 py-3 text-xs text-status-error">
              {eventsErr?.message || 'Unable to load security events from backend.'}
            </div>
          )}

          {eventsQuery.data && eventsQuery.data.events.length === 0 && (
            <div className="rounded-md border border-dashed border-border-default bg-bg-base/50 px-6 py-8 text-center">
              <p className="text-xs font-medium text-text-secondary">
                No security events recorded in SQLite yet.
              </p>
              <p className="mt-1 text-[11px] text-text-muted">
                Run a standard, document, or autonomous workflow — or trigger an attack simulation on
                the Evaluation page — to populate live records here.
              </p>
            </div>
          )}

          {eventsQuery.data && eventsQuery.data.events.length > 0 && (
            <div className="max-h-[340px] overflow-auto rounded-md border border-border-subtle">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 border-b border-border-default bg-bg-surface font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-3 py-2">Decision</th>
                    <th className="px-3 py-2">Category</th>
                    <th className="px-3 py-2">Mechanism</th>
                    <th className="px-3 py-2">Request ID</th>
                    <th className="px-3 py-2">Reason</th>
                    <th className="px-3 py-2">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {eventsQuery.data.events.map((ev, idx) => {
                    const dec = String(ev.security_decision ?? ev.decision ?? 'ALLOW').toUpperCase();
                    return (
                      <tr key={String(ev.event_id ?? idx)} className="text-text-secondary">
                        <td className="px-3 py-2 whitespace-nowrap">
                          <Badge
                            variant={dec === 'DENY' ? 'error' : dec === 'FILTER' ? 'warning' : 'success'}
                            className="font-mono text-[10px]"
                          >
                            {dec}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-text-primary whitespace-nowrap">
                          {ev.threat_category ?? 'NONE'}
                        </td>
                        <td className="px-3 py-2 font-mono text-[10px] whitespace-nowrap">
                          {ev.detection_mechanism ?? ev.source_component ?? '—'}
                        </td>
                        <td className="px-3 py-2 font-mono text-[10px] text-text-muted whitespace-nowrap">
                          {ev.request_id ?? '—'}
                        </td>
                        <td className="px-3 py-2 max-w-[300px] truncate">{ev.reason ?? '—'}</td>
                        <td className="px-3 py-2 font-mono text-[10px] text-text-muted whitespace-nowrap">
                          {ev.timestamp ? formatTimestamp(ev.timestamp) : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Compact Recent Workflow & Tool Traces */}
          {tracesQuery.data && (tracesQuery.data.workflows.length > 0 || (toolTracesQuery.data?.tool_executions.length ?? 0) > 0) && (
            <div className="grid grid-cols-1 gap-4 pt-2 lg:grid-cols-2">
              <div className="rounded-md border border-border-subtle bg-bg-base/40 p-3 space-y-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  Recent Workflows ({tracesQuery.data.count})
                </p>
                <div className="max-h-40 overflow-auto space-y-1.5 text-[11px]">
                  {tracesQuery.data.workflows.slice(0, 8).map((wf) => (
                    <div key={wf.request_id} className="flex items-center justify-between gap-2 rounded bg-bg-surface px-2.5 py-1.5">
                      <span className="font-mono text-text-primary truncate">{wf.request_id}</span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Badge variant="default" className="font-mono text-[9px]">{wf.mode}</Badge>
                        <Badge
                          variant={wf.status === 'completed' ? 'success' : wf.status === 'blocked' ? 'error' : 'warning'}
                          className="font-mono text-[9px]"
                        >
                          {wf.status}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-md border border-border-subtle bg-bg-base/40 p-3 space-y-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  Recent MCP Tool Executions ({toolTracesQuery.data?.count ?? 0})
                </p>
                {(!toolTracesQuery.data || toolTracesQuery.data.tool_executions.length === 0) ? (
                  <p className="text-[11px] text-text-muted">No tool invocations logged yet.</p>
                ) : (
                  <div className="max-h-40 overflow-auto space-y-1.5 text-[11px]">
                    {toolTracesQuery.data.tool_executions.slice(0, 8).map((t) => (
                      <div key={t.execution_id} className="flex items-center justify-between gap-2 rounded bg-bg-surface px-2.5 py-1.5">
                        <span className="font-mono text-text-primary truncate">
                          {t.agent_id} → {t.tool_name}
                        </span>
                        <Badge variant={t.decision === 'ALLOW' ? 'success' : 'error'} className="font-mono text-[9px] shrink-0">
                          {t.decision}{t.error_code ? `: ${t.error_code}` : ''}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* MCP Tools, Resources & Controlled Simulated Environment */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Wrench className="h-4 w-4 text-accent" />
              MCP Tools &amp; Resources
            </CardTitle>
            <CardDescription>
              Live registry from <code className="font-mono">GET /api/v1/mcp/tools</code> and{' '}
              <code className="font-mono">/resources</code>. All tools are local simulations gated by
              ToolGateway &amp; approval policy.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            {toolsQuery.isLoading && <p className="text-text-muted">Loading MCP tools…</p>}
            {toolsQuery.isError && (
              <p className="text-status-error">Unable to load MCP tool catalog from backend.</p>
            )}
            {toolsQuery.data && (
              <div className="space-y-2">
                {toolsQuery.data.tools.map((tool) => (
                  <div
                    key={tool.name}
                    className="rounded-md border border-border-subtle bg-bg-base/50 p-3 space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <code className="font-mono font-semibold text-text-primary">{tool.name}</code>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="default" className="font-mono text-[9px]">
                          risk: {tool.risk_level}
                        </Badge>
                        {tool.requires_human_approval && (
                          <Badge variant="warning" className="font-mono text-[9px]">
                            approval required
                          </Badge>
                        )}
                        <Badge variant="info" className="font-mono text-[9px]">
                          simulated
                        </Badge>
                      </div>
                    </div>
                    <p className="text-[11px] text-text-secondary">{tool.description}</p>
                  </div>
                ))}
              </div>
            )}

            {resourcesQuery.data && resourcesQuery.data.resources.length > 0 && (
              <div className="border-t border-border-subtle pt-3 space-y-1.5">
                <p className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  <Database className="h-3 w-3" />
                  Resources ({resourcesQuery.data.resources.length})
                </p>
                {resourcesQuery.data.resources.map((res) => (
                  <div key={res.uri} className="flex flex-wrap items-center justify-between gap-2 rounded bg-bg-base/40 px-2.5 py-1.5 text-[11px]">
                    <span className="font-mono text-text-primary truncate">{res.uri}</span>
                    <Badge variant="neutral" className="font-mono text-[9px]">
                      trust: {res.trust}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Server className="h-4 w-4 text-accent" />
              Controlled External Services
            </CardTitle>
            <CardDescription>
              Live status from <code className="font-mono">GET /api/v1/environment/services</code>.
              No real bookings, payments, or external network calls occur.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {servicesQuery.isLoading && <p className="text-text-muted">Loading services…</p>}
            {servicesQuery.isError && (
              <p className="text-status-error">Unable to reach environment services endpoint.</p>
            )}
            {servicesQuery.data &&
              servicesQuery.data.services.map((svc) => (
                <div
                  key={svc.name}
                  className="flex flex-col gap-1 rounded-md border border-border-subtle bg-bg-base/50 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <code className="font-mono font-semibold text-text-primary">{svc.name}</code>
                    <div className="flex items-center gap-1.5">
                      <Badge variant="default" className="font-mono text-[9px]">
                        mode: {svc.fault_mode}
                      </Badge>
                      <Badge variant="info" className="font-mono text-[9px]">
                        simulated
                      </Badge>
                    </div>
                  </div>
                  <p className="text-[11px] text-text-secondary">{svc.description}</p>
                </div>
              ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
