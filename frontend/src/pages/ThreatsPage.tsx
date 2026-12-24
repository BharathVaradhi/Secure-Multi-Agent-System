import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, FileCode2, Info, Search, ShieldAlert, X } from 'lucide-react';
import { PageHeader, PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  DetectionBadge,
  ProtectionBadge,
  SeverityBadge,
} from '@/components/security/ThreatBadges';
import { THREAT_CATEGORIES, THREAT_STATUS_META } from '@/data/threats';
import type { ProtectionStatus, ThreatSeverity } from '@/types/security';
import { cn } from '@/lib/utils';

type StatusFilter = 'all' | ProtectionStatus;
type SeverityFilter = 'all' | ThreatSeverity;

export function ThreatsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');

  const selectedId = searchParams.get('selected') || THREAT_CATEGORIES[0].id;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return THREAT_CATEGORIES.filter((t) => {
      if (statusFilter !== 'all' && t.protectionStatus !== statusFilter) return false;
      if (severityFilter !== 'all' && t.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.code.toLowerCase().includes(q) ||
        t.summary.toLowerCase().includes(q) ||
        t.controls.some((c) => c.toLowerCase().includes(q)) ||
        t.gaps.some((g) => g.toLowerCase().includes(q))
      );
    });
  }, [search, statusFilter, severityFilter]);

  const selectedThreat =
    THREAT_CATEGORIES.find((t) => t.id === selectedId) ?? filtered[0] ?? THREAT_CATEGORIES[0];

  const counts = useMemo(
    () => ({
      implemented: THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'implemented').length,
      partial: THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'partial').length,
      planned: THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'planned').length,
      unverified: THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'unverified').length,
    }),
    [],
  );

  const selectThreat = (id: string) => {
    setSearchParams({ selected: id });
  };

  return (
    <PageShell className="space-y-8">
      <PageHeader
        eyebrow="Security Coverage Matrix"
        title="Threat Monitor"
        description="Coverage status across the ten selected LLM multi-agent threat categories, mapped strictly to implemented backend controls and Stage 4.6 verification observations."
      />

      {/* Status Breakdown */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {(
          [
            { key: 'implemented', value: counts.implemented, tone: 'text-status-success' },
            { key: 'partial', value: counts.partial, tone: 'text-status-warning' },
            { key: 'planned', value: counts.planned, tone: 'text-status-info' },
            { key: 'unverified', value: counts.unverified, tone: 'text-status-neutral' },
          ] as const
        ).map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() =>
              setStatusFilter((prev) => (prev === item.key ? 'all' : item.key))
            }
            className={cn(
              'rounded-md border bg-bg-surface p-4 text-left transition-colors cursor-pointer',
              statusFilter === item.key
                ? 'border-accent bg-accent-muted/40'
                : 'border-border-default hover:border-border-strong',
            )}
          >
            <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
              {THREAT_STATUS_META[item.key].label}
            </p>
            <p className={cn('mt-1 text-2xl font-semibold', item.tone)}>{item.value}</p>
            <p className="mt-1 text-[11px] text-text-secondary line-clamp-1">
              {THREAT_STATUS_META[item.key].description}
            </p>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-col gap-3 rounded-md border border-border-default bg-bg-surface p-4 md:flex-row md:items-center md:justify-between">
        <div className="relative flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search threat name, code, control, or gap..."
            className="pl-9 pr-8 text-xs"
            aria-label="Search threats"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
            Severity:
          </span>
          {(['all', 'critical', 'high', 'medium'] as SeverityFilter[]).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                'rounded border px-2.5 py-1 text-[11px] font-medium capitalize transition-colors cursor-pointer',
                severityFilter === sev
                  ? 'border-accent bg-accent-muted text-text-primary'
                  : 'border-border-default bg-bg-base text-text-secondary hover:text-text-primary',
              )}
            >
              {sev}
            </button>
          ))}
          {(statusFilter !== 'all' || severityFilter !== 'all' || search) && (
            <button
              type="button"
              onClick={() => {
                setStatusFilter('all');
                setSeverityFilter('all');
                setSearch('');
              }}
              className="ml-1 font-mono text-[11px] text-accent hover:underline cursor-pointer"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Main Split View: Table + Detail */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1.25fr_0.95fr] lg:items-start">
        <Card className="overflow-hidden">
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Threat Categories ({filtered.length}/10)</CardTitle>
              <CardDescription>Select a row to inspect controls, gaps, and modules.</CardDescription>
            </div>
          </CardHeader>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-default bg-bg-base/50 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                <tr>
                  <th className="px-4 py-2.5">Code</th>
                  <th className="px-4 py-2.5">Threat Category</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Protection</th>
                  <th className="px-4 py-2.5">Detection</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-text-muted">
                      No threat categories match the active filters.
                    </td>
                  </tr>
                ) : (
                  filtered.map((threat) => {
                    const active = selectedThreat.id === threat.id;
                    return (
                      <tr
                        key={threat.id}
                        onClick={() => selectThreat(threat.id)}
                        className={cn(
                          'cursor-pointer transition-colors',
                          active
                            ? 'bg-accent-muted/35'
                            : 'hover:bg-bg-elevated/60',
                        )}
                      >
                        <td className="px-4 py-3 font-mono text-[11px] text-text-muted whitespace-nowrap">
                          {threat.code}
                        </td>
                        <td className="px-4 py-3 font-medium text-text-primary">
                          {threat.name}
                        </td>
                        <td className="px-4 py-3">
                          <SeverityBadge severity={threat.severity} />
                        </td>
                        <td className="px-4 py-3">
                          <ProtectionBadge status={threat.protectionStatus} />
                        </td>
                        <td className="px-4 py-3">
                          <DetectionBadge status={threat.detectionStatus} />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Card>

        {/* Detail Inspector */}
        <AnimatePresence mode="wait">
          <motion.div
            key={selectedThreat.id}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.18 }}
          >
            <Card className="lg:sticky lg:top-20">
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2 mb-1">
                  <span className="font-mono text-[11px] text-accent">{selectedThreat.code}</span>
                  <SeverityBadge severity={selectedThreat.severity} />
                  <ProtectionBadge status={selectedThreat.protectionStatus} />
                  <DetectionBadge status={selectedThreat.detectionStatus} />
                </div>
                <CardTitle className="text-base">{selectedThreat.name}</CardTitle>
                <CardDescription className="text-xs leading-relaxed">
                  {selectedThreat.summary}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-5 text-xs">
                <div>
                  <h4 className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-status-success">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Implemented Controls
                  </h4>
                  <ul className="space-y-1.5">
                    {selectedThreat.controls.map((control, i) => (
                      <li
                        key={i}
                        className="rounded border border-border-subtle bg-bg-base/50 px-3 py-2 leading-relaxed text-text-secondary"
                      >
                        {control}
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h4 className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-status-warning">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    Known Gaps &amp; Boundaries
                  </h4>
                  <ul className="space-y-1.5">
                    {selectedThreat.gaps.map((gap, i) => (
                      <li
                        key={i}
                        className="rounded border border-status-warning-border/40 bg-status-warning-bg/40 px-3 py-2 leading-relaxed text-text-primary"
                      >
                        {gap}
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h4 className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                    <FileCode2 className="h-3.5 w-3.5" />
                    Backend Modules
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedThreat.backendModules.map((mod) => (
                      <code
                        key={mod}
                        className="rounded border border-border-default bg-bg-elevated px-2 py-0.5 font-mono text-[10px] text-text-secondary"
                      >
                        {mod}
                      </code>
                    ))}
                  </div>
                </div>

                <div className="border-t border-border-subtle pt-3">
                  <p className="flex items-start gap-1.5 text-[11px] text-text-muted leading-relaxed">
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{selectedThreat.verificationRef}</span>
                  </p>
                </div>
              </CardContent>
            </Card>
          </motion.div>
        </AnimatePresence>
      </div>

      {/* Live Security Event History (Honest Empty State) */}
      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-text-secondary" />
              Security Event History
            </CardTitle>
            <CardDescription>
              Runtime alert feed from backend structured logging.
            </CardDescription>
          </div>
          <Badge variant="neutral">No API Feed</Badge>
        </CardHeader>
        <CardContent>
          <div className="rounded-md border border-dashed border-border-default bg-bg-base/50 px-6 py-8 text-center">
            <p className="text-xs font-medium text-text-secondary">
              No live security event stream is exposed by the FastAPI backend.
            </p>
            <p className="mt-1.5 mx-auto max-w-xl text-[11px] leading-relaxed text-text-muted">
              The backend currently emits safe structured log records (e.g.,{' '}
              <code className="font-mono text-text-secondary">input_security_decision</code>,{' '}
              <code className="font-mono text-text-secondary">agent_message_rejected</code>,{' '}
              <code className="font-mono text-text-secondary">agent_stage_failed</code>) to process
              logs only. No database or event-history endpoint is configured, so no synthetic events
              are rendered here.
            </p>
          </div>
        </CardContent>
      </Card>
    </PageShell>
  );
}
