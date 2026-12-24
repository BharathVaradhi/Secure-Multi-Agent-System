import { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import { Menu, Moon, Sun, X } from 'lucide-react';
import { BRANDING } from '@/lib/branding';
import { cn } from '@/lib/utils';
import { useBackendHealth } from '@/hooks/useBackendHealth';
import { useTheme } from '@/hooks/useTheme';
import { BrandMark } from './BrandMark';

const NAV_ITEMS = [
  { to: '/', label: 'Home' },
  { to: '/workflow', label: 'Workflow' },
  { to: '/threats', label: 'Threat Monitor' },
  { to: '/evaluation', label: 'Evaluation' },
  { to: '/architecture', label: 'Architecture' },
  { to: '/docs', label: 'Docs' },
  { to: '/about', label: 'About' },
] as const;

export function Header() {
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const health = useBackendHealth();

  const isOnline = health.data?.status === 'available';
  const isChecking = health.isLoading;

  const statusLabel = isChecking
    ? 'Checking API'
    : isOnline
      ? 'API Online'
      : 'API Unreachable';

  const isActive = (path: string) =>
    path === '/' ? location.pathname === '/' : location.pathname.startsWith(path);

  return (
    <header className="sticky top-0 z-40 w-full border-b border-border-default bg-bg-header backdrop-blur-md">
      <div className="mx-auto flex h-[60px] max-w-[1380px] items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        {/* Brand */}
        <Link
          to="/"
          className="flex items-center gap-2.5 shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent rounded-sm"
          onClick={() => setMobileOpen(false)}
        >
          <BrandMark />
          <div className="flex items-baseline gap-2">
            <span className="text-[15px] font-semibold tracking-[0.06em] text-text-primary">
              {BRANDING.name}
            </span>
            <span className="hidden sm:inline font-mono text-[10px] uppercase tracking-widest text-text-muted">
              {BRANDING.shortTag}
            </span>
          </div>
        </Link>

        {/* Desktop Nav */}
        <nav aria-label="Primary navigation" className="hidden lg:flex h-full items-center gap-0.5">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item.to);
            return (
              <Link
                key={item.to}
                to={item.to}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'relative inline-flex h-full items-center px-3 text-[13px] font-medium transition-colors',
                  active
                    ? 'text-text-primary'
                    : 'text-text-secondary hover:text-text-primary',
                )}
              >
                {item.label}
                {active && (
                  <motion.span
                    layoutId="nav-active-indicator"
                    transition={{ type: 'spring', stiffness: 460, damping: 36 }}
                    className="absolute inset-x-3 bottom-0 h-[2px] bg-accent"
                  />
                )}
              </Link>
            );
          })}
        </nav>

        {/* Right Controls */}
        <div className="flex items-center gap-2.5 shrink-0">
          <div
            className={cn(
              'hidden sm:inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-[11px] font-mono',
              isChecking
                ? 'border-border-default bg-bg-surface text-text-muted'
                : isOnline
                  ? 'border-status-success-border bg-status-success-bg text-status-success'
                  : 'border-status-error-border bg-status-error-bg text-status-error',
            )}
            title={`FastAPI /health status: ${statusLabel}`}
          >
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                isChecking
                  ? 'bg-text-muted animate-pulse'
                  : isOnline
                    ? 'bg-status-success'
                    : 'bg-status-error',
              )}
            />
            <span>{statusLabel}</span>
          </div>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border-default bg-bg-surface/80 text-text-secondary hover:text-text-primary hover:bg-bg-elevated transition-colors cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={mobileOpen}
            className="inline-flex lg:hidden h-8 w-8 items-center justify-center rounded-md border border-border-default bg-bg-surface/80 text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Navigation */}
      <AnimatePresence>
        {mobileOpen && (
          <motion.nav
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.18 }}
            aria-label="Mobile navigation"
            className="overflow-hidden border-t border-border-subtle bg-bg-surface lg:hidden"
          >
            <div className="mx-auto flex flex-col gap-1 px-4 py-3">
              {NAV_ITEMS.map((item) => {
                const active = isActive(item.to);
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    aria-current={active ? 'page' : undefined}
                    className={cn(
                      'flex items-center justify-between rounded-md px-3 py-2 text-sm font-medium transition-colors',
                      active
                        ? 'bg-accent-muted text-text-primary border border-accent-border'
                        : 'text-text-secondary hover:bg-bg-elevated hover:text-text-primary border border-transparent',
                    )}
                  >
                    <span>{item.label}</span>
                    {active && <span className="h-1.5 w-1.5 rounded-full bg-accent" />}
                  </Link>
                );
              })}
              <div className="mt-2 flex items-center justify-between border-t border-border-subtle pt-3 px-1 text-xs text-text-muted font-mono">
                <span>Backend Health</span>
                <span className={isOnline ? 'text-status-success' : 'text-status-error'}>
                  {statusLabel}
                </span>
              </div>
            </div>
          </motion.nav>
        )}
      </AnimatePresence>
    </header>
  );
}
