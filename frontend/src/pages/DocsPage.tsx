import { useState } from 'react';
import { BookOpen, Check, Copy, Terminal } from 'lucide-react';
import { PageHeader, PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  API_EXAMPLE_CURL,
  API_EXAMPLE_REQUEST,
  API_EXAMPLE_RESPONSE,
  DOC_SECTIONS,
  ENV_VARIABLES,
  RBAC_MATRIX,
} from '@/data/docs';
import { THREAT_CATEGORIES } from '@/data/threats';
import { ProtectionBadge } from '@/components/security/ThreatBadges';
import { cn } from '@/lib/utils';

function CodeBlock({ code, label }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div className="overflow-hidden rounded-md border border-border-default bg-bg-base">
      <div className="flex items-center justify-between border-b border-border-subtle bg-bg-elevated/50 px-3 py-1.5">
        <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-text-muted">
          <Terminal className="h-3 w-3" />
          {label ?? 'shell'}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 font-mono text-[10px] text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
        >
          {copied ? <Check className="h-3 w-3 text-status-success" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="overflow-x-auto p-3.5 font-mono text-[11px] leading-relaxed text-text-secondary">
        {code}
      </pre>
    </div>
  );
}

export function DocsPage() {
  const [activeSection, setActiveSection] = useState<string>('overview');

  return (
    <PageShell className="space-y-6">
      <PageHeader
        eyebrow="Technical Reference"
        title="Documentation"
        description="Operational reference grounded directly in repository configuration, backend schemas, RBAC policy, and Stage 4.6 verification artifacts. Never store or expose API keys in frontend code."
      />

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[220px_1fr] lg:items-start">
        {/* In-page table of contents */}
        <nav
          aria-label="Documentation sections"
          className="flex flex-wrap gap-1.5 lg:sticky lg:top-20 lg:flex-col"
        >
          <span className="hidden lg:flex items-center gap-1.5 px-2.5 pb-1.5 font-mono text-[10px] uppercase tracking-wider text-text-muted">
            <BookOpen className="h-3 w-3" />
            Contents
          </span>
          {DOC_SECTIONS.map((section) => (
            <a
              key={section.id}
              href={`#${section.id}`}
              onClick={() => setActiveSection(section.id)}
              className={cn(
                'rounded-md border px-3 py-1.5 text-xs transition-colors',
                activeSection === section.id
                  ? 'border-accent bg-accent-muted text-text-primary font-medium'
                  : 'border-transparent text-text-secondary hover:bg-bg-surface hover:text-text-primary',
              )}
            >
              {section.title}
            </a>
          ))}
        </nav>

        {/* Documentation content */}
        <div className="space-y-8 min-w-0">
          <section id="overview" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>Project Introduction</CardTitle>
                <CardDescription>
                  Scope, design constraints, and execution boundaries.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-sm leading-relaxed text-text-secondary">
                <p>
                  This repository implements a sequential LLM-based multi-agent pipeline (Retrieval
                  → Analysis → Action Proposal) wrapped inside an in-process security control plane.
                  Every sensitive operation is mediated by sealed agent identities, deterministic
                  role-based policy decisions (<code className="font-mono text-text-primary">phase2.1.rbac.v1</code>),
                  a policy enforcement point, validated inter-agent handoffs, and write-once
                  per-request workflow memory.
                </p>
                <p>
                  The Action Agent is strictly proposal-only: it emits structured recommendations
                  and possesses zero tool permissions. External datasets under{' '}
                  <code className="font-mono text-text-primary">datasets/</code> are frozen and
                  evaluation-only.
                </p>
              </CardContent>
            </Card>
          </section>

          <section id="getting-started" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>Getting Started &amp; Installation</CardTitle>
                <CardDescription>
                  Run the FastAPI backend and Vite React frontend locally on Windows PowerShell.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <p className="text-xs font-medium text-text-primary">
                    1. Start the FastAPI backend (port 8000)
                  </p>
                  <CodeBlock
                    label="powershell · backend"
                    code={`backend\\.venv\\Scripts\\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`}
                  />
                </div>
                <div className="space-y-2">
                  <p className="text-xs font-medium text-text-primary">
                    2. Run offline regression tests &amp; attack simulation
                  </p>
                  <CodeBlock
                    label="powershell · verification"
                    code={`backend\\.venv\\Scripts\\python.exe -m unittest discover -s tests -v\nbackend\\.venv\\Scripts\\python.exe -m compileall -q tests\\attack_simulation backend`}
                  />
                </div>
                <div className="space-y-2">
                  <p className="text-xs font-medium text-text-primary">
                    3. Start the frontend development server (proxies /api &amp; /health to port 8000)
                  </p>
                  <CodeBlock
                    label="powershell · frontend"
                    code={`cd frontend\nnpm install\nnpm run dev`}
                  />
                </div>
              </CardContent>
            </Card>
          </section>

          <section id="configuration" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>Configuration &amp; Environment Variables</CardTitle>
                <CardDescription>
                  Backend settings are loaded from <code className="font-mono">backend/.env</code>.
                  Never commit API keys or put provider credentials in <code className="font-mono">VITE_*</code> variables.
                </CardDescription>
              </CardHeader>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-default bg-bg-base/50 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                    <tr>
                      <th className="px-4 py-2.5">Variable</th>
                      <th className="px-4 py-2.5">Scope</th>
                      <th className="px-4 py-2.5">Default</th>
                      <th className="px-4 py-2.5">Purpose</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {ENV_VARIABLES.map((v) => (
                      <tr key={v.name} className="text-text-secondary">
                        <td className="px-4 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                          {v.name}
                        </td>
                        <td className="px-4 py-2.5">
                          <Badge variant={v.scope === 'Backend' ? 'info' : 'default'}>
                            {v.scope}
                          </Badge>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px]">{v.defaultValue}</td>
                        <td className="px-4 py-2.5 leading-relaxed">{v.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </section>

          <section id="api-reference" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>API Reference</CardTitle>
                <CardDescription>
                  Exact FastAPI contracts from <code className="font-mono">backend/api/routes/</code> and{' '}
                  <code className="font-mono">backend/api/schemas.py</code>.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-5">
                <div className="space-y-2 rounded-md border border-border-default bg-bg-base/40 p-4">
                  <div className="flex items-center gap-2">
                    <Badge variant="success" className="font-mono">GET</Badge>
                    <code className="font-mono text-xs text-text-primary">/health</code>
                  </div>
                  <p className="text-xs text-text-secondary">
                    Returns process readiness without probing the LLM provider:{' '}
                    <code className="font-mono text-text-primary">
                      {`{"status":"available","api":"available","workflow_initialized":true,"provider_health":"not_checked"}`}
                    </code>
                  </p>
                </div>

                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    <Badge variant="accent" className="font-mono">POST</Badge>
                    <code className="font-mono text-xs text-text-primary">/api/v1/workflows</code>
                  </div>
                  <CodeBlock label="request body · json" code={API_EXAMPLE_REQUEST} />
                  <CodeBlock label="curl" code={API_EXAMPLE_CURL} />
                  <CodeBlock label="response shape · 200 ok" code={API_EXAMPLE_RESPONSE} />
                  <p className="text-xs text-text-secondary leading-relaxed">
                    <strong>HTTP 422:</strong> Returned on schema validation failure or InputGateway
                    decisions (<code className="font-mono">input_rejected</code>,{' '}
                    <code className="font-mono">input_flagged</code>).{' '}
                    <strong>HTTP 429:</strong> Returned when the sliding-window rate limiter triggers.{' '}
                    <strong>HTTP 502:</strong> Returned if the workflow fails unexpectedly outside
                    normal stage error handling. Safe stage errors inside a 200 response appear in{' '}
                    <code className="font-mono">errors[]</code> with{' '}
                    <code className="font-mono">status: &quot;failed&quot;</code>.
                  </p>
                </div>

                <div className="space-y-2 rounded-md border border-border-default bg-bg-base/40 p-4 text-xs">
                  <p className="font-semibold text-text-primary">Additional Implemented Endpoints</p>
                  <div className="grid grid-cols-1 gap-1.5 font-mono text-[11px] text-text-secondary sm:grid-cols-2">
                    <span>POST /api/v1/documents/workflow</span>
                    <span>POST /api/v1/workflows/autonomous</span>
                    <span>GET /api/v1/environment/services</span>
                    <span>GET /api/v1/mcp/tools · /resources</span>
                    <span>POST /mcp · DELETE /mcp (GET 405)</span>
                    <span>POST /api/v1/rag/search · /rag/ingest*</span>
                    <span>GET /api/v1/security/events*</span>
                    <span>GET /api/v1/traces/workflows · /messages · /tools*</span>
                    <span>GET /api/v1/attack-simulation/scenarios</span>
                    <span>POST /api/v1/attack-simulation/run*</span>
                    <span>POST /api/v1/experiments/run* · GET /experiments*</span>
                    <span>GET /api/v1/evaluation/summary*</span>
                  </div>
                  <p className="text-[11px] text-text-muted pt-1">
                    * Admin-gated via <code className="font-mono">require_admin_auth</code>: loopback-only in local dev, or requires{' '}
                    <code className="font-mono">SENTRA_ADMIN_API_KEY</code> when configured.
                  </p>
                </div>
              </CardContent>
            </Card>
          </section>

          <section id="security-architecture" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>RBAC Policy Matrix (phase2.1.rbac.v1)</CardTitle>
                <CardDescription>
                  Immutable default-deny permissions enforced by <code className="font-mono">PolicyDecisionPoint</code>.
                </CardDescription>
              </CardHeader>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-default bg-bg-base/50 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                    <tr>
                      <th className="px-4 py-2.5">Role</th>
                      <th className="px-4 py-2.5">Exact Action → Resource Grants</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {RBAC_MATRIX.map((row) => (
                      <tr key={row.role}>
                        <td className="px-4 py-3 font-mono font-semibold text-text-primary align-top">
                          {row.role}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap gap-1.5">
                            {row.permissions.map((perm) => (
                              <code
                                key={perm}
                                className="rounded border border-border-default bg-bg-base px-2 py-0.5 font-mono text-[10px] text-text-secondary"
                              >
                                {perm}
                              </code>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </section>

          <section id="threat-model" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>Threat Categories Overview</CardTitle>
                <CardDescription>
                  Summary of the ten monitored categories and current implementation maturity.
                </CardDescription>
              </CardHeader>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-default bg-bg-base/50 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                    <tr>
                      <th className="px-4 py-2.5">Code</th>
                      <th className="px-4 py-2.5">Category</th>
                      <th className="px-4 py-2.5">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {THREAT_CATEGORIES.map((t) => (
                      <tr key={t.id}>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-text-muted">{t.code}</td>
                        <td className="px-4 py-2.5 text-text-primary font-medium">{t.name}</td>
                        <td className="px-4 py-2.5">
                          <ProtectionBadge status={t.protectionStatus} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </section>

          <section id="troubleshooting" className="scroll-mt-24">
            <Card>
              <CardHeader>
                <CardTitle>Troubleshooting</CardTitle>
                <CardDescription>
                  Common local integration issues and safe diagnostic steps.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs leading-relaxed text-text-secondary">
                <div className="rounded border border-border-subtle bg-bg-base/50 p-3.5">
                  <p className="font-semibold text-text-primary">API Unreachable in header</p>
                  <p className="mt-1">
                    Confirm FastAPI is listening on <code className="font-mono">http://127.0.0.1:8000</code>{' '}
                    and that the Vite dev server proxy target matches <code className="font-mono">VITE_BACKEND_URL</code>.
                    The backend has no CORS middleware enabled by default, so use the Vite proxy in development.
                  </p>
                </div>
                <div className="rounded border border-border-subtle bg-bg-base/50 p-3.5">
                  <p className="font-semibold text-text-primary">HTTP 422 · input_flagged</p>
                  <p className="mt-1">
                    <code className="font-mono">RuleBasedInjectionDetector</code> matched one of the 7 baseline
                    injection patterns (e.g., &ldquo;ignore previous instructions&rdquo;). Automated execution stops
                    before agent invocation.
                  </p>
                </div>
                <div className="rounded border border-border-subtle bg-bg-base/50 p-3.5">
                  <p className="font-semibold text-text-primary">Empty evidence list</p>
                  <p className="mt-1">
                    <code className="font-mono">LocalRAGStore</code> uses TF-IDF cosine retrieval by default
                    (with optional pluggable dense embeddings). Queries with no overlapping tokens above the
                    minimum score return zero chunks while still running downstream stages.
                  </p>
                </div>
                <div className="rounded border border-border-subtle bg-bg-base/50 p-3.5">
                  <p className="font-semibold text-text-primary">provider_rate_limited / provider_error</p>
                  <p className="mt-1">
                    Check server-side <code className="font-mono">backend/.env</code> provider credentials, quota,
                    and <code className="font-mono">LLM_TIMEOUT_SECONDS</code>. Never paste API keys into the browser.
                  </p>
                </div>
              </CardContent>
            </Card>
          </section>
        </div>
      </div>
    </PageShell>
  );
}
