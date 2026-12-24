import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Clock,
  Cpu,
  Database,
  Lock,
  Network,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ProtectionBadge } from '@/components/security/ThreatBadges';
import { THREAT_CATEGORIES } from '@/data/threats';
import { STAGE46_METADATA, DATASET_TOTALS } from '@/data/evaluation';
import { useBackendHealth } from '@/hooks/useBackendHealth';
import { useWorkflowHistory } from '@/hooks/useWorkflowHistory';
import { BRANDING } from '@/lib/branding';
import { DISPLAY_API_TARGET } from '@/services/api';
import { formatDuration, formatTimestamp } from '@/lib/utils';

const PIPELINE_STEPS = [
  {
    index: '01',
    title: 'Retrieval Agent',
    role: 'retrieval_agent',
    icon: Database,
    detail: 'Reads screened evidence from ProtectedDocumentStore and tags every item trust="untrusted".',
  },
  {
    index: '02',
    title: 'Analysis Agent',
    role: 'analysis_agent',
    icon: Sparkles,
    detail: 'Cross-checks memory provenance and generates schema-validated findings citing evidence IDs.',
  },
  {
    index: '03',
    title: 'Action Agent',
    role: 'action_agent',
    icon: ShieldCheck,
    detail: 'Emits proposal-only recommendations (investigate, notify, contain, no_recommendation).',
  },
];

const SECURITY_PILLARS = [
  {
    title: 'Input Security Gateway',
    detail: 'NFKC normalization, control-char rejection, UTF-8 byte caps, and 4 deterministic injection rules.',
    module: 'input_gateway.py',
  },
  {
    title: 'Identity & RBAC Control Plane',
    detail: 'Sealed in-process agent principals with default-deny PolicyDecisionPoint (phase2.1.rbac.v1).',
    module: 'identity.py · policy.py · enforcement.py',
  },
  {
    title: 'Message & Memory Boundaries',
    detail: 'Route/schema/size-validated agent handoffs and write-once transient WorkflowMemory.',
    module: 'communication.py · workflow_memory.py',
  },
  {
    title: 'Allowlisted Tool Gateway',
    detail: 'Standalone PEP-gated tool allowlist with call budgets. Zero real tools wired to the graph.',
    module: 'tool_gateway.py',
  },
];

export function HomePage() {
  const health = useBackendHealth();
  const { history } = useWorkflowHistory();

  const isOnline = health.data?.status === 'available';
  const workflowReady = Boolean(health.data?.workflow_initialized);

  const implementedCount = THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'implemented').length;
  const partialCount = THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'partial').length;
  const unverifiedCount = THREAT_CATEGORIES.filter((t) => t.protectionStatus === 'unverified').length;

  return (
    <PageShell className="space-y-10">
      {/* Hero */}
      <section className="relative overflow-hidden rounded-lg border border-border-default bg-bg-surface bg-grid-subtle p-6 sm:p-10 lg:p-12">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/60 to-transparent" />
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-[1.35fr_0.65fr] lg:items-center">
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="accent" className="font-mono uppercase tracking-wider">
                {BRANDING.policyVersion}
              </Badge>
              <Badge variant="default" className="font-mono">
                FastAPI · LangGraph · RBAC PEP/PDP
              </Badge>
            </div>

            <div className="space-y-3">
              <h1 className="text-3xl font-semibold tracking-tight text-text-primary sm:text-4xl lg:text-[42px] lg:leading-[1.12]">
                {BRANDING.name} — Multi-Agent Security Operations Console
              </h1>
              <p className="max-w-2xl text-sm sm:text-base leading-relaxed text-text-secondary">
                {BRANDING.tagline}. Execute real isolated workflows, inspect untrusted evidence
                and proposal-only outputs, audit deterministic control boundaries, and track
                documented security gaps without fabricated telemetry.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Button asChild size="lg">
                <Link to="/workflow">
                  <Play className="h-4 w-4" />
                  Run Workflow
                </Link>
              </Button>
              <Button asChild variant="secondary" size="lg">
                <Link to="/architecture">
                  <Network className="h-4 w-4" />
                  View Architecture
                </Link>
              </Button>
              <Button asChild variant="ghost" size="lg">
                <Link to="/threats">
                  Threat Monitor
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </Button>
            </div>
          </div>

          {/* Live Runtime Status Panel */}
          <div className="rounded-md border border-border-default bg-bg-base/90 p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-border-subtle pb-3">
              <span className="font-mono text-[11px] uppercase tracking-[0.12em] text-text-muted">
                Backend Runtime Probe
              </span>
              {health.isLoading ? (
                <Badge variant="neutral">Probing…</Badge>
              ) : isOnline ? (
                <Badge variant="success">Available</Badge>
              ) : (
                <Badge variant="error">Unreachable</Badge>
              )}
            </div>

            <dl className="space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-text-secondary">Target Endpoint</dt>
                <dd className="font-mono text-text-primary">{DISPLAY_API_TARGET}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-text-secondary">GET /health API</dt>
                <dd className="font-mono text-text-primary">
                  {health.data?.api ?? (health.isLoading ? 'checking' : 'unavailable')}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-text-secondary">LangGraph Initialized</dt>
                <dd className="font-mono text-text-primary">
                  {health.data ? (workflowReady ? 'true' : 'false') : 'unknown'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-text-secondary">Provider Health</dt>
                <dd className="font-mono text-text-muted">
                  {health.data?.provider_health ?? 'not_checked'}
                </dd>
              </div>
              <div className="border-t border-border-subtle pt-3">
                <div className="flex items-center gap-1.5 text-text-secondary">
                  <Cpu className="h-3.5 w-3.5 text-text-muted" />
                  <span>Configured LLM Provider</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-text-muted">
                  Not exposed by <code className="font-mono text-text-secondary">/health</code>.
                  Backend supports <code className="font-mono text-text-secondary">gemini</code> and{' '}
                  <code className="font-mono text-text-secondary">groq</code> via server-side{' '}
                  <code className="font-mono text-text-secondary">LLM_PROVIDER</code>.
                </p>
              </div>
            </dl>
          </div>
        </div>
      </section>

      {/* Metrics Row (strictly real grounded counts) */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-5 space-y-1.5">
            <p className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
              Threat Matrix Coverage
            </p>
            <p className="text-2xl font-semibold text-text-primary">
              {implementedCount} <span className="text-sm font-normal text-text-muted">/ 10 impl.</span>
            </p>
            <p className="text-xs text-text-secondary">
              {partialCount} partial · {unverifiedCount} unverified
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-5 space-y-1.5">
            <p className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
              Stage 4.6 Simulation
            </p>
            <p className="text-2xl font-semibold text-text-primary">
              {STAGE46_METADATA.pass}{' '}
              <span className="text-sm font-normal text-status-success">PASS</span>
              <span className="mx-1.5 text-text-muted">·</span>
              {STAGE46_METADATA.inconclusive}{' '}
              <span className="text-sm font-normal text-status-warning">INC.</span>
            </p>
            <p className="text-xs text-text-secondary">
              {STAGE46_METADATA.totalScenarios} offline scenarios · {STAGE46_METADATA.fail} FAIL
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-5 space-y-1.5">
            <p className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
              Evaluation Dataset Freeze
            </p>
            <p className="text-2xl font-semibold text-text-primary">
              {DATASET_TOTALS.processedRecords.toLocaleString()}
            </p>
            <p className="text-xs text-text-secondary">
              Evaluation-only records · {DATASET_TOTALS.rawFiles} raw files
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-5 space-y-1.5">
            <p className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
              Offline Regression Tests
            </p>
            <p className="text-2xl font-semibold text-text-primary">
              {STAGE46_METADATA.unitTestsPassed}{' '}
              <span className="text-sm font-normal text-text-muted">passed</span>
            </p>
            <p className="text-xs text-text-secondary">
              Checksums verified: {STAGE46_METADATA.checksumsVerified}
            </p>
          </CardContent>
        </Card>
      </section>

      {/* Workflow Overview + Security Summary */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-accent" />
              Agent Workflow Overview
            </CardTitle>
            <CardDescription>
              Sequential LangGraph pipeline gated by InputGateway, PEP/PDP, and validated handoffs.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {PIPELINE_STEPS.map((step) => {
              const Icon = step.icon;
              return (
                <div
                  key={step.index}
                  className="flex items-start gap-3 rounded-md border border-border-subtle bg-bg-base/50 p-3.5"
                >
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-border-default bg-bg-elevated text-text-secondary">
                    <Icon className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-accent">{step.index}</span>
                      <h3 className="text-sm font-semibold text-text-primary">{step.title}</h3>
                      <code className="font-mono text-[10px] text-text-muted">{step.role}</code>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">{step.detail}</p>
                  </div>
                </div>
              );
            })}
            <div className="pt-1">
              <Button asChild variant="outline" size="sm">
                <Link to="/workflow">
                  Open Workflow Console
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-accent" />
              Security Architecture Summary
            </CardTitle>
            <CardDescription>
              In-process control plane boundaries verified under Stage 4.6 offline inspection.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {SECURITY_PILLARS.map((pillar) => (
              <div
                key={pillar.title}
                className="flex flex-col justify-between rounded-md border border-border-subtle bg-bg-base/50 p-3.5"
              >
                <div>
                  <h3 className="text-xs font-semibold text-text-primary">{pillar.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">
                    {pillar.detail}
                  </p>
                </div>
                <p className="mt-2.5 font-mono text-[10px] text-text-muted">{pillar.module}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      </section>

      {/* Ten Threat Categories Snapshot */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold tracking-tight text-text-primary">
              Ten Selected Threat Categories
            </h2>
            <p className="mt-1 text-xs text-text-secondary">
              Status strictly distinguishes implemented controls, partial baselines, and unverified areas.
            </p>
          </div>
          <Button asChild variant="outline" size="sm">
            <Link to="/threats">
              Inspect All 10 Threats
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </Button>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {THREAT_CATEGORIES.map((threat) => (
            <Link
              key={threat.id}
              to={`/threats?selected=${threat.id}`}
              className="group flex flex-col justify-between rounded-md border border-border-default bg-bg-surface p-3.5 transition-colors hover:border-border-strong hover:bg-bg-elevated/60"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] text-text-muted">{threat.code}</span>
                  <ProtectionBadge status={threat.protectionStatus} />
                </div>
                <h3 className="mt-2 text-xs font-semibold leading-snug text-text-primary group-hover:text-accent transition-colors">
                  {threat.name}
                </h3>
              </div>
              <p className="mt-2 font-mono text-[10px] text-text-muted uppercase">
                {threat.severity}
              </p>
            </Link>
          ))}
        </div>
      </section>

      {/* Recent Session History & Evaluation Snapshot */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-text-secondary" />
                Recent Workflow Activity
              </CardTitle>
              <CardDescription>
                Real executions performed during this browser session (never fabricated).
              </CardDescription>
            </div>
            {history.length > 0 && (
              <Badge variant="default" className="font-mono">
                {history.length}
              </Badge>
            )}
          </CardHeader>
          <CardContent>
            {history.length === 0 ? (
              <div className="rounded border border-dashed border-border-default bg-bg-base/50 px-4 py-8 text-center">
                <p className="text-xs font-medium text-text-secondary">
                  No workflow executions recorded in this session.
                </p>
                <p className="mt-1 text-[11px] text-text-muted">
                  The backend does not expose persistent workflow history. Run a live workflow to see results here.
                </p>
                <Button asChild size="sm" variant="secondary" className="mt-4">
                  <Link to="/workflow">Run First Workflow</Link>
                </Button>
              </div>
            ) : (
              <div className="divide-y divide-border-subtle rounded-md border border-border-default bg-bg-base/40">
                {history.slice(0, 5).map((entry) => (
                  <div
                    key={`${entry.request_id}-${entry.timestamp}`}
                    className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-medium text-text-primary">{entry.queryPreview}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-text-muted">
                        {entry.request_id} · {formatTimestamp(entry.timestamp)} ·{' '}
                        {formatDuration(entry.durationMs)}
                      </p>
                    </div>
                    <Badge
                      variant={
                        entry.status === 'completed'
                          ? 'success'
                          : entry.status === 'blocked'
                            ? 'accent'
                            : entry.status === 'rejected'
                              ? 'warning'
                              : 'error'
                      }
                      className={
                        entry.status === 'blocked'
                          ? 'bg-accent text-white border-accent-border uppercase font-mono'
                          : undefined
                      }
                    >
                      {entry.status}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-text-secondary" />
              Evaluation Snapshot
            </CardTitle>
            <CardDescription>
              Distinguishes completed Stage 4.6 verification from pending benchmark metrics.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="rounded-md border border-border-default bg-bg-base/50 p-3.5 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-medium text-text-primary">
                  {STAGE46_METADATA.runId}
                </span>
                <Badge variant="success">Verified Artifact</Badge>
              </div>
              <p className="text-text-secondary leading-relaxed">
                13 project-native oracle checks passed, 0 failed, and 14 cases remained inconclusive
                (11 observation-only dataset stimuli + 3 documented capability-gap probes).
              </p>
            </div>

            <div className="rounded-md border border-dashed border-border-default bg-bg-base/30 p-3.5 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-text-primary">
                  Precision / Recall / F1 / FPR / Latency
                </span>
                <Badge variant="neutral">Pending</Badge>
              </div>
              <p className="text-text-muted leading-relaxed">
                ML detection and baseline-vs-secured benchmark experiments have not been executed yet.
                No synthetic scores are displayed.
              </p>
            </div>

            <Button asChild variant="outline" size="sm">
              <Link to="/evaluation">
                Open Evaluation Dashboard
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </CardContent>
        </Card>
      </section>
    </PageShell>
  );
}
