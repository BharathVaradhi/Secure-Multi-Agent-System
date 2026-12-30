import { useState } from 'react';
import { KeyRound, Lock, Unlock } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

interface AdminKeyPromptProps {
  message?: string;
  adminKey: string;
  onApplyKey: (key: string) => void;
}

/**
 * In-memory-only runtime credential prompt for admin-protected endpoints.
 * Never persisted to localStorage/sessionStorage and never read from VITE_* env vars.
 */
export function AdminKeyPrompt({ message, adminKey, onApplyKey }: AdminKeyPromptProps) {
  const [draft, setDraft] = useState(adminKey);

  return (
    <div className="rounded-md border border-status-warning-border bg-status-warning-bg/35 p-4 text-xs">
      <div className="flex items-start gap-2.5">
        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-status-warning" />
        <div className="flex-1 space-y-2.5">
          <div>
            <p className="font-semibold text-text-primary">Administrator authentication required</p>
            <p className="mt-0.5 text-text-secondary leading-relaxed">
              {message ||
                'This backend requires SENTRA_ADMIN_API_KEY for telemetry and simulation endpoints. Enter the key for this browser tab only (stored strictly in React memory, never saved to disk or VITE_*).'}
            </p>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onApplyKey(draft.trim());
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <KeyRound className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted" />
              <Input
                type="password"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="Enter runtime admin key..."
                className="h-8 pl-8 font-mono text-xs"
                autoComplete="off"
              />
            </div>
            <Button type="submit" size="sm" variant="secondary">
              <Unlock className="h-3.5 w-3.5" />
              Unlock &amp; Retry
            </Button>
            {adminKey && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => {
                  setDraft('');
                  onApplyKey('');
                }}
              >
                Clear Key
              </Button>
            )}
          </form>
        </div>
      </div>
    </div>
  );
}
