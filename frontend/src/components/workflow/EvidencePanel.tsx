import { AlertTriangle, FileText } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { RetrievedEvidence } from '@/types/api';

export function EvidencePanel({ evidence }: { evidence: RetrievedEvidence[] }) {
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-text-secondary" />
            Retrieved Evidence
          </CardTitle>
          <CardDescription>
            Source-linked documents screened by InputGateway and tagged untrusted.
          </CardDescription>
        </div>
        <Badge variant="default" className="font-mono">
          {evidence.length} {evidence.length === 1 ? 'item' : 'items'}
        </Badge>
      </CardHeader>
      <CardContent>
        {evidence.length === 0 ? (
          <div className="rounded border border-dashed border-border-default bg-bg-base/50 px-4 py-6 text-center">
            <p className="text-xs text-text-secondary">
              No matching documents were returned from the Retrieval Agent&apos;s document store for
              this query.
            </p>
            <p className="mt-1 font-mono text-[11px] text-text-muted">
              Note: Backend currently uses the 4-document in-memory DemoCorpusStore.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-border-subtle rounded-md border border-border-default bg-bg-base/40">
            {evidence.map((item) => (
              <div key={item.evidence_id} className="p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="rounded border border-border-strong bg-bg-elevated px-2 py-0.5 font-mono text-[11px] font-medium text-text-primary">
                      {item.evidence_id}
                    </span>
                    <span className="font-mono text-[11px] text-text-muted break-all">
                      {item.source}
                    </span>
                  </div>
                  <Badge variant="warning">
                    <AlertTriangle className="h-3 w-3" />
                    trust: {item.trust}
                  </Badge>
                </div>
                <p className="mt-2.5 text-sm leading-relaxed text-text-primary">{item.text}</p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
