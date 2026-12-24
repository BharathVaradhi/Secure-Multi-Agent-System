import { Link, Route, Routes } from 'react-router-dom';
import { AppLayout } from '@/components/layout/AppLayout';
import { PageShell } from '@/components/layout/PagePrimitives';
import { Button } from '@/components/ui/button';
import { HomePage } from '@/pages/HomePage';
import { WorkflowPage } from '@/pages/WorkflowPage';
import { ThreatsPage } from '@/pages/ThreatsPage';
import { EvaluationPage } from '@/pages/EvaluationPage';
import { ArchitecturePage } from '@/pages/ArchitecturePage';
import { DocsPage } from '@/pages/DocsPage';
import { AboutPage } from '@/pages/AboutPage';

function NotFoundPage() {
  return (
    <PageShell className="flex flex-col items-center justify-center py-24 text-center">
      <p className="font-mono text-xs uppercase tracking-[0.2em] text-accent">404</p>
      <h1 className="mt-2 text-2xl font-semibold text-text-primary">Page not found</h1>
      <p className="mt-2 max-w-md text-sm text-text-secondary">
        The requested route does not exist in this console.
      </p>
      <Button asChild className="mt-6" variant="secondary">
        <Link to="/">Return to Home</Link>
      </Button>
    </PageShell>
  );
}

export function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<HomePage />} />
        <Route path="/workflow" element={<WorkflowPage />} />
        <Route path="/threats" element={<ThreatsPage />} />
        <Route path="/evaluation" element={<EvaluationPage />} />
        <Route path="/architecture" element={<ArchitecturePage />} />
        <Route path="/docs" element={<DocsPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
