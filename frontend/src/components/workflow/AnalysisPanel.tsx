import { AlertCircle, CheckCircle2, Sparkles } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { AnalysisResult, FindingConfidence } from '@/types/api';

function confidenceVariant(confidence: FindingConfidence) {
  if (confidence === 'high') return 'success';
  if (confidence === 'medium') return 'warning';
  return 'neutral';
}

export function AnalysisPanel({ analysis }: { analysis: AnalysisResult | null }) {
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-text-secondary" />
            Analysis Result
          </CardTitle>
          <CardDescription>
            Schema-validated reasoning grounded only in supplied evidence IDs.
          </CardDescription>
        </div>
        {analysis && (
          <Badge variant="default" className="font-mono">
            {analysis.findings.length} {analysis.findings.length === 1 ? 'finding' : 'findings'}
          </Badge>
        )}
      </CardHeader>
      <CardContent className="space-y-5">
        {!analysis ? (
          <p className="text-xs text-text-muted">
            No analysis result was returned for this workflow run.
          </p>
        ) : (
          <>
            <div>
              <h4 className="mb-1.5 font-mono text-[11px] uppercase tracking-wider text-text-muted">
                Summary
              </h4>
              <p className="text-sm leading-relaxed text-text-primary">{analysis.summary}</p>
            </div>

            <div>
              <h4 className="mb-2 font-mono text-[11px] uppercase tracking-wider text-text-muted">
                Findings
              </h4>
              {analysis.findings.length === 0 ? (
                <p className="rounded border border-dashed border-border-default bg-bg-base/50 px-3.5 py-3 text-xs text-text-secondary">
                  No evidence-backed findings were emitted for this query.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {analysis.findings.map((finding, index) => (
                    <div
                      key={`${index}-${finding.finding.slice(0, 24)}`}
                      className="rounded-md border border-border-default bg-bg-base/40 p-3.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <p className="flex-1 text-sm leading-relaxed text-text-primary">
                          {finding.finding}
                        </p>
                        <Badge variant={confidenceVariant(finding.confidence)}>
                          {finding.confidence} confidence
                        </Badge>
                      </div>
                      <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                          Citations:
                        </span>
                        {finding.evidence_ids.length === 0 ? (
                          <span className="font-mono text-[11px] text-text-muted">none</span>
                        ) : (
                          finding.evidence_ids.map((id) => (
                            <span
                              key={id}
                              className="rounded border border-border-strong bg-bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-text-secondary"
                            >
                              {id}
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h4 className="mb-2 font-mono text-[11px] uppercase tracking-wider text-text-muted">
                Limitations
              </h4>
              {analysis.limitations.length === 0 ? (
                <p className="flex items-center gap-1.5 text-xs text-text-muted">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  No limitations reported by the Analysis Agent.
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {analysis.limitations.map((limitation, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-2 rounded border border-border-subtle bg-bg-elevated/40 px-3 py-2 text-xs leading-relaxed text-text-secondary"
                    >
                      <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-warning" />
                      <span>{limitation}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
