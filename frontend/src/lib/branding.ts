/**
 * Configurable product identity, team, and publication metadata.
 * Update values here or via Vite environment variables (VITE_BRAND_NAME, VITE_BRAND_TAGLINE).
 */
export interface BrandingConfig {
  name: string;
  shortTag: string;
  tagline: string;
  subtitle: string;
  policyVersion: string;
  apiVersion: string;
  repositoryName: string;
  authorsConfigured: boolean;
  authors: Array<{
    name: string;
    role: string;
    affiliation?: string;
  }>;
  institution: string | null;
  publication: {
    status: string;
    title: string;
    venue: string | null;
    year: string | null;
    doiOrUrl: string | null;
  };
}

export const BRANDING: BrandingConfig = {
  name: import.meta.env.VITE_BRAND_NAME || 'SENTRA',
  shortTag: 'SEC-MAS',
  tagline:
    import.meta.env.VITE_BRAND_TAGLINE ||
    'Secure Communication Architecture for LLM-Based Multi-Agent Systems',
  subtitle:
    'In-process security control plane, policy-gated agent orchestration, and evidence-grounded workflow console.',
  policyVersion: 'phase2.1.rbac.v1',
  apiVersion: 'v1',
  repositoryName: 'secure-multi-agent-system',
  authorsConfigured: false,
  authors: [],
  institution: null,
  publication: {
    status: 'Not configured (pre-submission / configurable)',
    title: 'Secure Communication Architecture for LLM-Based Multi-Agent Systems',
    venue: null,
    year: null,
    doiOrUrl: null,
  },
};
