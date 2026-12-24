import { useCallback, useState } from 'react';
import type { WorkflowHistoryEntry } from '@/types/api';

const STORAGE_KEY = 'sentra-session-workflow-history';
const MAX_ENTRIES = 12;

function readInitial(): WorkflowHistoryEntry[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as WorkflowHistoryEntry[]) : [];
  } catch {
    return [];
  }
}

/**
 * Stores ONLY real workflow executions performed by this user in the current browser session.
 * Never pre-seeded with fabricated history.
 */
export function useWorkflowHistory() {
  const [history, setHistory] = useState<WorkflowHistoryEntry[]>(readInitial);

  const addEntry = useCallback((entry: WorkflowHistoryEntry) => {
    setHistory((prev) => {
      const next = [entry, ...prev].slice(0, MAX_ENTRIES);
      try {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota errors
      }
      return next;
    });
  }, []);

  const clearHistory = useCallback(() => {
    setHistory([]);
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
  }, []);

  return { history, addEntry, clearHistory };
}
