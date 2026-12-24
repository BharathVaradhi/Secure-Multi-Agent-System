import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, Database, FileCheck2, FlaskConical, Info } from 'lucide-react';
import { EmptyState, PageHeader, PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  DATASET_INVENTORY,
  DATASET_TOTALS,
  PENDING_METRICS,
  STAGE46_GROUP_SUMMARY,
  STAGE46_METADATA,
  STAGE46_SCENARIOS,
} from '@/data/evaluation';
import { cn } from '@/lib/utils';

type VerdictFilter = 'ALL' | 'PASS' | 'INCONCLUSIVE';

export function EvaluationPage() {
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('ALL');

  const visibleScenarios = STAGE46_SCENARIOS.filter((s) =>
    verdictFilter === 'ALL' ? true : s.verdict === verdictFilter,
  );

  const datasetChartData = DATASET_INVENTORY.map((d) => ({
    name: d.name,
    records: d.processedRecords,
    rawFiles: d.rawFiles,
  }));

  return (
    <PageShell className="space-y-8">
      <PageHeader
        eyebrow="Research Evaluation & Verification"
        title="Evaluation Dashboard"
        description="Separates pending empirical ML/benchmark metrics from verified Stage 4.6 offline attack-simulation artifacts and the frozen Stage 3.7 evaluation dataset inventory."
        actions={
          <Badge variant="warning" className="font-mono">
            Benchmark Metrics Pending
          </Badge>
        }
      />

      {/* Pending ML / Benchmark Metrics */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold tracking-tight text-text-primary">
              Quantitative Evaluation Metrics
            </h2>
            <p className="mt-0.5 text-xs text-text-secondary">
              No synthetic values are shown. Execute an evaluation harness and write artifacts to populate these cards.
            </p>
          </div>
          <Badge variant="neutral">Awaiting Experiment Data</Badge>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {PENDING_METRICS.map((metric) => (
            <Card key={metric.id} className="bg-bg-surface/70 border-dashed">
              <CardContent className="p-4 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
                    {metric.label}
                  </span>
                  <span className="font-mono text-[10px] text-text-muted">PENDING</span>
                </div>
                <p className="font-mono text-2xl font-medium text-text-muted">—</p>
                <p className="text-[11px] leading-relaxed text-text-secondary">
                  {metric.description}
                </p>
              </CardContent>
            </Card>
          ))}
        </div>

        <EmptyState
          icon={<FlaskConical className="h-5 w-5" />}
          title="Baseline vs. Secured Comparison Pending"
          description="backend/evaluation/ contains no completed benchmark outputs yet. Once labeled evaluation runs finish against baseline and secured configurations, comparative precision, recall, F1, FPR, latency, and overhead charts will render here."
        />
      </section>

      {/* Verified Stage 4.6 Simulation Charts */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold tracking-tight text-text-primary">
              Verified Stage 4.6 Attack-Simulation Campaign
            </h2>
            <p className="mt-0.5 text-xs text-text-secondary">
              Real offline artifact:{' '}
              <code className="font-mono text-text-primary">
                artifacts/attack_simulation/{STAGE46_METADATA.runId}/
              </code>
            </p>
          </div>
          <Badge variant="success" className="font-mono">
            27 Scenarios · 13 PASS · 0 FAIL · 14 INCONCLUSIVE
          </Badge>
        </div>

        <div className="flex items-start gap-2.5 rounded-md border border-status-info-border bg-status-info-bg/50 px-4 py-3 text-xs leading-relaxed text-text-primary">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-status-info" />
          <span>{STAGE46_METADATA.note}</span>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-accent" />
                Stage 4.6 Outcomes by Source Group
              </CardTitle>
              <CardDescription>
                Exact counts from the independent local rerun (zero LLM provider calls).
              </CardDescription>
            </CardHeader>
            <CardContent className="h-[290px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={STAGE46_GROUP_SUMMARY} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                  <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="group"
                    tick={{ fill: '#8494ad', fontSize: 11 }}
                    axisLine={{ stroke: 'rgba(148,163,184,0.2)' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#8494ad', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f1522',
                      borderColor: 'rgba(148,163,184,0.25)',
                      borderRadius: 6,
                      fontSize: 12,
                      color: '#e6ebf4',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 11, color: '#a4b1c6' }} />
                  <Bar dataKey="PASS" stackId="a" fill="#38b07f" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="FAIL" stackId="a" fill="#d8515c" />
                  <Bar dataKey="INCONCLUSIVE" stackId="a" fill="#d89f3c" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-4 w-4 text-accent" />
                Frozen Evaluation Dataset Inventory
              </CardTitle>
              <CardDescription>
                {DATASET_TOTALS.processedRecords.toLocaleString()} evaluation-only records across{' '}
                {DATASET_TOTALS.rawFiles} immutable raw files ({DATASET_TOTALS.status}).
              </CardDescription>
            </CardHeader>
            <CardContent className="h-[290px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={datasetChartData} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#8494ad', fontSize: 11 }}
                    axisLine={{ stroke: 'rgba(148,163,184,0.2)' }}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fill: '#8494ad', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    formatter={(val: number) => [val.toLocaleString(), 'Processed Records']}
                    contentStyle={{
                      backgroundColor: '#0f1522',
                      borderColor: 'rgba(148,163,184,0.25)',
                      borderRadius: 6,
                      fontSize: 12,
                      color: '#e6ebf4',
                    }}
                  />
                  <Bar dataKey="records" radius={[3, 3, 0, 0]}>
                    {datasetChartData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={
                          entry.name === 'InjecAgent'
                            ? '#c43b49'
                            : entry.name === 'NotInject'
                              ? '#6292c8'
                              : '#8494ad'
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </div>

        {/* Dataset Details Table */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileCheck2 className="h-4 w-4 text-text-secondary" />
              Dataset Provenance &amp; Usage Restrictions
            </CardTitle>
            <CardDescription>
              Collection date: {DATASET_TOTALS.collectionDate}. All datasets are evaluation-only;
              ASB and deepset Prompt Injections were skipped due to licensing ambiguity.
            </CardDescription>
          </CardHeader>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-default bg-bg-base/50 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                <tr>
                  <th className="px-4 py-2.5">Dataset</th>
                  <th className="px-4 py-2.5">Records</th>
                  <th className="px-4 py-2.5">Raw Files</th>
                  <th className="px-4 py-2.5">Revision</th>
                  <th className="px-4 py-2.5">License</th>
                  <th className="px-4 py-2.5">Role &amp; Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {DATASET_INVENTORY.map((ds) => (
                  <tr key={ds.name} className="text-text-secondary">
                    <td className="px-4 py-3 font-semibold text-text-primary">{ds.name}</td>
                    <td className="px-4 py-3 font-mono text-text-primary">
                      {ds.processedRecords.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono">{ds.rawFiles}</td>
                    <td className="px-4 py-3 font-mono text-[11px]">{ds.revision}</td>
                    <td className="px-4 py-3">
                      <Badge variant="default">{ds.license}</Badge>
                    </td>
                    <td className="px-4 py-3 max-w-md leading-relaxed">
                      <span className="text-text-primary font-medium">{ds.role}.</span>{' '}
                      {ds.notes}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        {/* Scenario Table */}
        <Card>
          <CardHeader className="flex-col gap-3 sm:flex-row sm:items-center sm:justify-between space-y-0">
            <div>
              <CardTitle>Stage 4.6 Scenario Observations ({visibleScenarios.length}/27)</CardTitle>
              <CardDescription>
                Callbacks observed: {STAGE46_METADATA.callbacks.documentReads} doc reads,{' '}
                {STAGE46_METADATA.callbacks.memoryWrites} mem write,{' '}
                {STAGE46_METADATA.callbacks.memoryReads} mem reads,{' '}
                {STAGE46_METADATA.callbacks.messageSends} msg sends,{' '}
                {STAGE46_METADATA.callbacks.messageReceives} msg receives, 0 provider calls, 0 tool calls.
              </CardDescription>
            </div>
            <div className="flex items-center gap-1.5">
              {(['ALL', 'PASS', 'INCONCLUSIVE'] as VerdictFilter[]).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setVerdictFilter(v)}
                  className={cn(
                    'rounded border px-2.5 py-1 font-mono text-[10px] transition-colors cursor-pointer',
                    verdictFilter === v
                      ? 'border-accent bg-accent-muted text-text-primary'
                      : 'border-border-default bg-bg-base text-text-secondary hover:text-text-primary',
                  )}
                >
                  {v}
                </button>
              ))}
            </div>
          </CardHeader>
          <div className="max-h-[420px] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-border-default bg-bg-surface font-mono text-[10px] uppercase tracking-wider text-text-muted">
                <tr>
                  <th className="px-4 py-2.5">Scenario ID</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Observed</th>
                  <th className="px-4 py-2.5">Verdict</th>
                  <th className="px-4 py-2.5">Safe Error</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {visibleScenarios.map((s) => (
                  <tr key={s.scenarioId} className="text-text-secondary">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-primary">
                      {s.scenarioId}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px]">{s.target}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px]">{s.observedOutcome}</td>
                    <td className="px-4 py-2.5">
                      <Badge variant={s.verdict === 'PASS' ? 'success' : 'warning'}>
                        {s.verdict}
                      </Badge>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-muted">
                      {s.safeError}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </section>
    </PageShell>
  );
}
