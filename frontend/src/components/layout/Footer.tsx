import { Link } from 'react-router-dom';
import { BRANDING } from '@/lib/branding';

export function Footer() {
  return (
    <footer className="mt-auto border-t border-border-subtle bg-bg-surface/40">
      <div className="mx-auto flex max-w-[1380px] flex-col gap-4 px-4 py-6 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
        <div className="flex flex-col gap-1">
          <p className="text-xs font-medium text-text-secondary">
            {BRANDING.name} — {BRANDING.tagline}
          </p>
          <p className="font-mono text-[11px] text-text-muted">
            Policy: {BRANDING.policyVersion} · API: {BRANDING.apiVersion} · Action Agent is proposal-only (no external execution)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs text-text-muted">
          <Link to="/workflow" className="hover:text-text-primary transition-colors">
            Workflow
          </Link>
          <Link to="/threats" className="hover:text-text-primary transition-colors">
            Threats
          </Link>
          <Link to="/architecture" className="hover:text-text-primary transition-colors">
            Architecture
          </Link>
          <Link to="/docs" className="hover:text-text-primary transition-colors">
            Docs
          </Link>
        </div>
      </div>
    </footer>
  );
}
