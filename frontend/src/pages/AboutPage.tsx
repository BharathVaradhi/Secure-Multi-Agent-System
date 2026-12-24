import { BookOpen, CheckCircle2, Compass, Layers, Shield, Users } from 'lucide-react';
import { PageHeader, PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { BRANDING } from '@/lib/branding';

const OBJECTIVES = [
  'Enforce deterministic, default-deny identity and RBAC authorization between specialized LLM agents.',
  'Isolate untrusted user input, context, and retrieved evidence behind input validation and strict JSON contracts.',
  'Prevent excessive agency by separating analysis from proposal generation with zero direct tool execution.',
  'Validate control boundaries reproducibly using offline attack simulations and frozen evaluation-only datasets.',
  'Document real capability gaps transparently instead of claiming unverified end-to-end security.',
];

const CONTRIBUTIONS = [
  {
    title: 'In-Process Security Control Plane',
    detail:
      'Sealed AgentIdentityRegistry capabilities, PolicyDecisionPoint (phase2.1.rbac.v1), and fail-closed PolicyEnforcementPoint wrapping every agent operation.',
  },
  {
    title: 'Contract-Validated Agent Handoffs',
    detail:
      'CommunicationGateway and message_validator.py enforcing allowed routes, schemas, evidence ID integrity, and 128 KiB envelope caps.',
  },
  {
    title: 'Ephemeral Provenance-Tagged Memory',
    detail:
      'Transient write-once WorkflowMemory preventing cross-request contamination and blocking silent overwrites.',
  },
  {
    title: 'Bounded Evaluation & Audit Harness',
    detail:
      'Stage 4.6 27-scenario attack simulation framework paired with a SHA-256 frozen 2,548-record evaluation-only corpus.',
  },
];

const TECH_STACK = {
  Backend: ['Python 3.10', 'FastAPI', 'LangGraph', 'Pydantic', 'Google GenAI SDK', 'httpx (Groq)'],
  Security: ['Sealed Identity Registry', 'RBAC PDP / PEP', 'InputGateway (NFKC + regex)', 'WorkflowMemory', 'ToolGateway (unwired)'],
  Frontend: ['React 19', 'TypeScript (strict)', 'Vite', 'Tailwind CSS v4', 'shadcn/ui (Radix)', 'Framer Motion', 'Recharts', 'React Flow', 'TanStack Query', 'React Hook Form + Zod'],
  Evaluation: ['AgentDojo (39)', 'InjecAgent (2,170)', 'NotInject (339)', 'Stage 4.6 Runner (27 scenarios)', 'unittest (88 tests)'],
};

export function AboutPage() {
  return (
    <PageShell className="space-y-8">
      <PageHeader
        eyebrow="Research Overview"
        title={`About ${BRANDING.name}`}
        description={BRANDING.tagline}
      />

      {/* Overview & Problem Statement */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-accent" />
              Project Overview
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm leading-relaxed text-text-secondary">
            <p>
              <strong className="text-text-primary">{BRANDING.name}</strong> is the security
              operations and monitoring frontend for the{' '}
              <code className="font-mono text-text-primary">{BRANDING.repositoryName}</code>{' '}
              research platform. It provides direct execution of the FastAPI + LangGraph workflow
              alongside transparent visibility into threat controls, architectural boundaries, and
              verification evidence.
            </p>
            <p>
              Branding, team attribution, and publication fields are centralized in{' '}
              <code className="font-mono text-text-primary">frontend/src/lib/branding.ts</code> so
              the platform can be renamed or updated cleanly without touching UI components.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Compass className="h-4 w-4 text-accent" />
              Research Problem Statement
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm leading-relaxed text-text-secondary">
            <p>
              LLM-based multi-agent systems expand the attack surface beyond single-model prompts:
              untrusted retrieved documents can hijack downstream agents, forged or over-privileged
              principals can access unauthorized state, unvalidated handoffs can propagate poisoned
              context, and excessive agency can turn reasoning errors into real-world side effects.
            </p>
            <p>
              This project investigates how deterministic, least-privilege architectural controls
              limit blast radius even when underlying model defenses remain imperfect.
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Objectives & Contributions */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Objectives</CardTitle>
            <CardDescription>Core engineering and research goals.</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2.5 text-xs leading-relaxed text-text-secondary">
              {OBJECTIVES.map((obj, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 rounded border border-border-subtle bg-bg-base/50 px-3 py-2.5"
                >
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-success" />
                  <span>{obj}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Proposed Contributions</CardTitle>
            <CardDescription>Architectural primitives implemented in this repository.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {CONTRIBUTIONS.map((item) => (
              <div
                key={item.title}
                className="rounded border border-border-subtle bg-bg-base/50 p-3.5"
              >
                <h3 className="text-xs font-semibold text-text-primary">{item.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-text-secondary">{item.detail}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Technology Stack */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-text-secondary" />
            Technology Stack
          </CardTitle>
          <CardDescription>Actual libraries and modules verified in the repository.</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {Object.entries(TECH_STACK).map(([group, items]) => (
            <div
              key={group}
              className="rounded-md border border-border-subtle bg-bg-base/40 p-3.5 space-y-2.5"
            >
              <h3 className="font-mono text-[11px] uppercase tracking-wider text-accent">
                {group}
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {items.map((item) => (
                  <Badge key={item} variant="default" className="text-[10px]">
                    {item}
                  </Badge>
                ))}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Team & Publication (Configurable — no invented authors/venues) */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Users className="h-4 w-4 text-text-secondary" />
              Team &amp; Attribution
            </CardTitle>
            <CardDescription>Configurable metadata (src/lib/branding.ts).</CardDescription>
          </CardHeader>
          <CardContent className="text-xs text-text-secondary leading-relaxed">
            {BRANDING.authorsConfigured && BRANDING.authors.length > 0 ? (
              <ul className="space-y-2">
                {BRANDING.authors.map((author) => (
                  <li key={author.name} className="flex items-center justify-between">
                    <span className="font-medium text-text-primary">{author.name}</span>
                    <span className="text-text-muted">{author.role}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="rounded border border-dashed border-border-default bg-bg-base/40 px-4 py-5 text-center">
                <p className="font-medium text-text-secondary">
                  Authors and institution are not configured.
                </p>
                <p className="mt-1 text-[11px] text-text-muted">
                  Populate <code className="font-mono">BRANDING.authors</code> and{' '}
                  <code className="font-mono">BRANDING.institution</code> in{' '}
                  <code className="font-mono">src/lib/branding.ts</code> when ready.
                </p>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <BookOpen className="h-4 w-4 text-text-secondary" />
              Research &amp; Publication
            </CardTitle>
            <CardDescription>Configurable publication status.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-text-muted">Title</span>
              <span className="text-right font-medium text-text-primary">
                {BRANDING.publication.title}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-text-muted">Status</span>
              <Badge variant="neutral">{BRANDING.publication.status}</Badge>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-text-muted">Venue / Year</span>
              <span className="font-mono text-text-muted">
                {BRANDING.publication.venue ?? 'Unassigned'}
                {BRANDING.publication.year ? ` · ${BRANDING.publication.year}` : ''}
              </span>
            </div>
            {BRANDING.publication.doiOrUrl && (
              <div className="flex items-center justify-between gap-2">
                <span className="text-text-muted">Reference</span>
                <span className="font-mono text-text-secondary">{BRANDING.publication.doiOrUrl}</span>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </PageShell>
  );
}
