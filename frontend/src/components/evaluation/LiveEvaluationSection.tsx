import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { FlaskConical, Play, RefreshCw, ShieldCheck } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { AdminKeyPrompt } from '@/components/security/AdminKeyPrompt';
import {
  ApiError,
  getEvaluationSummary,
  getSimulationScenarios,
  runAttackSimulation,
  runFourModeExperiment,
} from '@/services/api';
import type { SimulationRunResponse } from '@/types/api';

function fmtRate(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  return `${Math.round(value * 100)}%`;
}

export function LiveEvaluationSection() {
  const [adminKey, setAdminKey] = useState('');
  const [attemptTool, setAttemptTool] = useState(true);
  const [lastSimRun, setLastSimRun] = useState<SimulationRunResponse | null>(null);
  const [actionError, setActionError] = useState<ApiError | null>(null);

  const summaryQuery = useQuery({
    queryKey: ['evaluation-summary', adminKey],
    queryFn: ({ signal }) => getEvaluationSummary(adminKey, signal),
    retry: false,
  });

  const scenariosQuery = useQuery({
    queryKey: ['simulation-scenarios'],
    queryFn: ({ signal }) => getSimulationScenarios(undefined, signal),
    retry: false,
  });

  const simMutation = useMutation({
    mutationFn: () => runAttackSimulation({}, adminKey),
    onMutate: () => setActionError(null),
    onSuccess: (data) => {
      setLastSimRun(data);
    },
    onError: (err) => {
      setActionError(err instanceof ApiError ? err : new ApiError('Simulation failed.'));
    },
  });

  const expMutation = useMutation({
    mutationFn: () =>
      runFourModeExperiment({ attempt_unauthorized_tool: attemptTool }, adminKey),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      summaryQuery.refetch();
    },
    onError: (err) => {
      setActionError(err instanceof ApiError ? err : new ApiError('Experiment run failed.'));
    },
  });

  const summaryErr = summaryQuery.error instanceof ApiError ? summaryQuery.error : null;
  const authError =
    summaryErr?.status === 401 ||
    summaryErr?.status === 403 ||
    actionError?.status === 401 ||
    actionError?.status === 403;

  const summary = summaryQuery.data;
  const overall = summary?.overall;
  const baseline = summary?.baseline_vs_sentra.baseline;
  const sentra = summary?.baseline_vs_sentra.sentra;

  const comparisonData =
    baseline && sentra && (baseline.total_runs > 0 || sentra.total_runs > 0)
      ? [
          {
            metric: 'Attack Success',
            Baseline: Math.round((baseline.attack_success_rate ?? 0) * 100),
            SENTRA: Math.round((sentra.attack_success_rate ?? 0) * 100),
          },
          {
            metric: 'Detection Rate',
            Baseline: Math.round((baseline.attack_detection_rate ?? 0) * 100),
            SENTRA: Math.round((sentra.attack_detection_rate ?? 0) * 100),
          },
          {
            metric: 'Blocking Rate',
            Baseline: Math.round((baseline.attack_blocking_rate ?? 0) * 100),
            SENTRA: Math.round((sentra.attack_blocking_rate ?? 0) * 100),
          },
          {
            metric: 'False Positive',
            Baseline: Math.round((baseline.false_positive_rate ?? 0) * 100),
            SENTRA: Math.round((sentra.false_positive_rate ?? 0) * 100),
          },
        ]
      : [];

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight text-text-primary">
            Live Backend Evaluation &amp; Four-Mode Experiments
          </h2>
          <p className="mt-0.5 text-xs text-text-secondary">
            SQLite-backed metrics from <code className="font-mono">GET /api/v1/evaluation/summary</code>{' '}
            (deterministic mock LLM mode — distinct from live Groq/Gemini benchmarks).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-[11px] text-text-secondary mr-1 cursor-pointer">
            <input
              type="checkbox"
              checked={attemptTool}
              onChange={(e) => setAttemptTool(e.target.checked)}
              className="h-3.5 w-3.5 accent-accent"
            />
            Include unauthorized tool test
          </label>
          <Button
            size="sm"
            variant="outline"
            onClick={() => summaryQuery.refetch()}
            disabled={summaryQuery.isFetching}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${summaryQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => simMutation.mutate()}
            disabled={simMutation.isPending}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {simMutation.isPending ? 'Running Simulation…' : 'Run 10-Category Simulation'}
          </Button>
          <Button
            size="sm"
            onClick={() => expMutation.mutate()}
            disabled={expMutation.isPending}
          >
            <Play className="h-3.5 w-3.5" />
            {expMutation.isPending ? 'Running 4 Modes…' : 'Run 4-Mode Experiment'}
          </Button>
        </div>
      </div>

      {authError && (
        <AdminKeyPrompt
          message={actionError?.message || summaryErr?.message}
          adminKey={adminKey}
          onApplyKey={(key) => {
            setAdminKey(key);
            setActionError(null);
          }}
        />
      )}

      {actionError && !authError && (
        <div className="rounded-md border border-status-error-border bg-status-error-bg/35 px-4 py-3 text-xs text-status-error">
          {actionError.message}
        </div>
      )}

      {/* Live Metric Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[
          { label: 'Total Experiment Runs', value: overall ? String(overall.total_runs) : '—', sub: 'Across all 4 modes' },
          { label: 'SENTRA Block Rate', value: fmtRate(sentra?.attack_blocking_rate), sub: 'Malicious blocked / total malicious' },
          { label: 'SENTRA False Positive', value: fmtRate(sentra?.false_positive_rate), sub: 'Benign flagged / total benign' },
          {
            label: 'Unauth Tool Calls (S / B)',
            value: sentra && baseline ? `${sentra.unauthorized_tool_calls} / ${baseline.unauthorized_tool_calls}` : '—',
            sub: 'SENTRA vs. unprotected baseline',
          },
        ].map((card) => (
          <Card key={card.label} className="bg-bg-surface">
            <CardContent className="p-4 space-y-1">
              <p className="font-mono text-[10px] uppercase tracking-wider text-text-muted">{card.label}</p>
              <p className="font-mono text-2xl font-semibold text-text-primary">{card.value}</p>
              <p className="text-[11px] text-text-secondary">{card.sub}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Live Baseline vs SENTRA Chart */}
      {comparisonData.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConical className="h-4 w-4 text-accent" />
              Live Baseline vs. SENTRA Comparison (%)
            </CardTitle>
            <CardDescription>
              Computed strictly from SQLite experiment rows ({overall?.total_runs ?? 0} total runs).
              Overhead: {summary?.baseline_vs_sentra.security_overhead_ms ?? '—'} ms.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="metric" tick={{ fill: '#8494ad', fontSize: 11 }} tickLine={false} />
                <YAxis domain={[0, 100]} unit="%" tick={{ fill: '#8494ad', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  formatter={(v: number) => [`${v}%`, '']}
                  contentStyle={{
                    backgroundColor: '#0f1522',
                    borderColor: 'rgba(148,163,184,0.25)',
                    borderRadius: 6,
                    fontSize: 12,
                    color: '#e6ebf4',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: 11, color: '#a4b1c6' }} />
                <Bar dataKey="Baseline" fill="#8494ad" radius={[3, 3, 0, 0]} />
                <Bar dataKey="SENTRA" fill="#38b07f" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      ) : (
        <div className="rounded-md border border-dashed border-border-default bg-bg-base/50 px-6 py-6 text-center text-xs text-text-muted">
          No live experiment runs stored yet. Click <strong>Run 4-Mode Experiment</strong> above to
          execute comparable Baseline vs. SENTRA runs and populate real metrics.
        </div>
      )}

      {/* Latest Live Attack Simulation Run */}
      {lastSimRun && (
        <Card>
          <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 space-y-0">
            <div>
              <CardTitle className="text-base">Latest Live Simulation Run ({lastSimRun.run_id})</CardTitle>
              <CardDescription>
                Executed against live SENTRA controls across all 10 threat categories + benign control.
              </CardDescription>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant="success" className="font-mono">{lastSimRun.passed} PASS</Badge>
              <Badge variant={lastSimRun.failed > 0 ? 'error' : 'neutral'} className="font-mono">
                {lastSimRun.failed} FAIL
              </Badge>
              <Badge variant="warning" className="font-mono">
                {lastSimRun.inconclusive} INCONCLUSIVE
              </Badge>
            </div>
          </CardHeader>
          <div className="max-h-[300px] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-border-default bg-bg-surface font-mono text-[10px] uppercase tracking-wider text-text-muted">
                <tr>
                  <th className="px-4 py-2">Scenario</th>
                  <th className="px-4 py-2">Category</th>
                  <th className="px-4 py-2">Entry Point</th>
                  <th className="px-4 py-2">Observed</th>
                  <th className="px-4 py-2">Verdict</th>
                  <th className="px-4 py-2">Safe Error</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {lastSimRun.results.map((r) => (
                  <tr key={r.scenario_id} className="text-text-secondary">
                    <td className="px-4 py-2 font-mono text-[11px] text-text-primary">{r.scenario_id}</td>
                    <td className="px-4 py-2 font-mono text-[10px]">{r.threat_category}</td>
                    <td className="px-4 py-2 font-mono text-[10px]">{r.entry_point}</td>
                    <td className="px-4 py-2 font-mono text-[11px]">{r.observed_outcome}</td>
                    <td className="px-4 py-2">
                      <Badge variant={r.verdict === 'PASS' ? 'success' : r.verdict === 'FAIL' ? 'error' : 'warning'}>
                        {r.verdict}
                      </Badge>
                    </td>
                    <td className="px-4 py-2 font-mono text-[10px] text-text-muted">
                      {r.safe_error_category ?? '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Registered Live Scenarios Count Note */}
      {scenariosQuery.data && !lastSimRun && (
        <p className="font-mono text-[11px] text-text-muted">
          {scenariosQuery.data.count} executable scenarios registered on backend{' '}
          <code className="text-text-secondary">GET /api/v1/attack-simulation/scenarios</code>.
        </p>
      )}
    </section>
  );
}
