import { useMemo, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { AlertTriangle, CheckCircle2, FileCode2, Layers } from 'lucide-react';
import { PageHeader, PageShell } from '@/components/layout/PagePrimitives';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  ARCHITECTURE_COMPONENTS,
  type ArchitectureLayer,
} from '@/data/architecture';
import { cn } from '@/lib/utils';

interface ArchNodeData extends Record<string, unknown> {
  componentId: string;
  label: string;
  shortRole: string;
  layer: ArchitectureLayer;
  selected: boolean;
}

const LAYER_STYLES: Record<ArchitectureLayer, { ring: string; tag: string; dot: string }> = {
  pipeline: {
    ring: 'border-border-strong bg-bg-surface',
    tag: 'Pipeline',
    dot: 'bg-accent',
  },
  control: {
    ring: 'border-status-info-border bg-bg-surface',
    tag: 'Control Plane',
    dot: 'bg-status-info',
  },
  data: {
    ring: 'border-status-warning-border bg-bg-surface',
    tag: 'Transient State',
    dot: 'bg-status-warning',
  },
  provider: {
    ring: 'border-status-success-border bg-bg-surface',
    tag: 'LLM Provider',
    dot: 'bg-status-success',
  },
  standalone: {
    ring: 'border-dashed border-border-strong bg-bg-base',
    tag: 'Unwired Module',
    dot: 'bg-text-muted',
  },
};

function ArchitectureNode({ data }: NodeProps<Node<ArchNodeData>>) {
  const style = LAYER_STYLES[data.layer];
  return (
    <div
      className={cn(
        'w-[168px] rounded-md border px-3 py-2.5 text-left transition-all cursor-pointer',
        style.ring,
        data.selected && 'ring-2 ring-accent border-accent shadow-md',
      )}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !bg-border-strong !border-0" />
      <Handle type="target" id="top" position={Position.Top} className="!h-2 !w-2 !bg-border-strong !border-0" />
      <div className="flex items-center gap-1.5 mb-1">
        <span className={cn('h-1.5 w-1.5 rounded-full shrink-0', style.dot)} />
        <span className="font-mono text-[9px] uppercase tracking-wider text-text-muted truncate">
          {style.tag}
        </span>
      </div>
      <p className="text-[12px] font-semibold leading-tight text-text-primary">{data.label}</p>
      <p className="mt-1 font-mono text-[10px] text-text-secondary truncate">{data.shortRole}</p>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !bg-border-strong !border-0" />
      <Handle type="source" id="bottom" position={Position.Bottom} className="!h-2 !w-2 !bg-border-strong !border-0" />
    </div>
  );
}

const NODE_TYPES = { archNode: ArchitectureNode };

const INITIAL_POSITIONS: Record<string, { x: number; y: number }> = {
  'user-query': { x: 0, y: 180 },
  fastapi: { x: 205, y: 180 },
  'input-gateway': { x: 410, y: 180 },
  retrieval: { x: 625, y: 180 },
  analysis: { x: 840, y: 180 },
  action: { x: 1055, y: 180 },
  response: { x: 1270, y: 180 },
  identity: { x: 380, y: 20 },
  pdp: { x: 625, y: 20 },
  pep: { x: 840, y: 20 },
  memory: { x: 625, y: 345 },
  'comm-gateway': { x: 840, y: 345 },
  'llm-client': { x: 1055, y: 345 },
  'tool-gateway': { x: 1270, y: 345 },
};

const RAW_EDGES: Array<{
  id: string;
  source: string;
  target: string;
  label?: string;
  sourceHandle?: string;
  targetHandle?: string;
  dashed?: boolean;
  color?: string;
}> = [
  // Primary pipeline
  { id: 'e1', source: 'user-query', target: 'fastapi', color: '#c43b49' },
  { id: 'e2', source: 'fastapi', target: 'input-gateway', color: '#c43b49' },
  { id: 'e3', source: 'input-gateway', target: 'retrieval', color: '#c43b49' },
  { id: 'e4', source: 'retrieval', target: 'analysis', label: 'EvidenceHandoff', color: '#c43b49' },
  { id: 'e5', source: 'analysis', target: 'action', label: 'AnalysisHandoff', color: '#c43b49' },
  { id: 'e6', source: 'action', target: 'response', color: '#c43b49' },
  // Control plane links
  { id: 'e-id-pep', source: 'identity', target: 'pdp', dashed: true, color: '#6292c8' },
  { id: 'e-pdp-pep', source: 'pdp', target: 'pep', label: 'ALLOW/DENY', color: '#6292c8' },
  { id: 'e-pep-ret', source: 'pep', target: 'retrieval', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#6292c8' },
  { id: 'e-pep-ana', source: 'pep', target: 'analysis', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#6292c8' },
  { id: 'e-pep-act', source: 'pep', target: 'action', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#6292c8' },
  // Memory & Communication
  { id: 'e-ret-mem', source: 'retrieval', target: 'memory', sourceHandle: 'bottom', targetHandle: 'top', label: 'write once', color: '#d89f3c' },
  { id: 'e-mem-ana', source: 'memory', target: 'analysis', sourceHandle: 'bottom', targetHandle: 'top', label: 'read', dashed: true, color: '#d89f3c' },
  { id: 'e-comm-ana', source: 'comm-gateway', target: 'analysis', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#6292c8' },
  { id: 'e-comm-act', source: 'comm-gateway', target: 'action', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#6292c8' },
  // LLM provider links
  { id: 'e-ana-llm', source: 'analysis', target: 'llm-client', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#38b07f' },
  { id: 'e-act-llm', source: 'action', target: 'llm-client', sourceHandle: 'bottom', targetHandle: 'top', dashed: true, color: '#38b07f' },
];

export function ArchitecturePage() {
  const [selectedId, setSelectedId] = useState<string>('input-gateway');

  const nodes = useMemo<Node<ArchNodeData>[]>(
    () =>
      Object.values(ARCHITECTURE_COMPONENTS).map((comp) => ({
        id: comp.id,
        type: 'archNode',
        position: INITIAL_POSITIONS[comp.id] ?? { x: 0, y: 0 },
        data: {
          componentId: comp.id,
          label: comp.label,
          shortRole: comp.shortRole,
          layer: comp.layer,
          selected: comp.id === selectedId,
        },
        draggable: true,
      })),
    [selectedId],
  );

  const edges = useMemo<Edge[]>(
    () =>
      RAW_EDGES.map((edge) => ({
        id: edge.id,
        source: edge.source,
        target: edge.target,
        sourceHandle: edge.sourceHandle,
        targetHandle: edge.targetHandle,
        label: edge.label,
        type: 'smoothstep',
        animated: !edge.dashed && edge.color === '#c43b49',
        style: {
          stroke: edge.color ?? '#8494ad',
          strokeWidth: edge.dashed ? 1.3 : 1.8,
          strokeDasharray: edge.dashed ? '5 4' : undefined,
        },
        labelStyle: { fill: '#a4b1c6', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' },
        labelBgStyle: { fill: '#0b0f17', fillOpacity: 0.85 },
        labelBgPadding: [4, 2] as [number, number],
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: edge.color ?? '#8494ad',
          width: 14,
          height: 14,
        },
      })),
    [],
  );

  const selected = ARCHITECTURE_COMPONENTS[selectedId] ?? ARCHITECTURE_COMPONENTS['input-gateway'];

  return (
    <PageShell className="space-y-6">
      <PageHeader
        eyebrow="Interactive Topology"
        title="System Architecture"
        description="End-to-end execution graph and in-process security control plane derived directly from backend/orchestration/orchestrator.py and backend/security/*. Click any node to inspect its contract and boundaries."
      />

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-md border border-border-default bg-bg-surface px-4 py-2.5 text-[11px] text-text-secondary">
        <span className="flex items-center gap-1.5 font-mono uppercase tracking-wider text-text-muted">
          <Layers className="h-3.5 w-3.5" />
          Layers:
        </span>
        {Object.entries(LAYER_STYLES).map(([key, val]) => (
          <span key={key} className="inline-flex items-center gap-1.5">
            <span className={cn('h-2 w-2 rounded-full', val.dot)} />
            {val.tag}
          </span>
        ))}
        <span className="ml-auto font-mono text-[10px] text-text-muted">
          Drag nodes or zoom to explore · All simulated tools are gated by ToolGateway &amp; MCP
        </span>
      </div>

      {/* Canvas + Detail Panel */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[1fr_360px]">
        <div className="h-[520px] w-full overflow-hidden rounded-md border border-border-default bg-bg-base bg-grid-subtle">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={NODE_TYPES}
            onNodeClick={(_event, node) => setSelectedId(node.id)}
            fitView
            fitViewOptions={{ padding: 0.14 }}
            minZoom={0.4}
            maxZoom={1.6}
            proOptions={{ hideAttribution: false }}
          >
            <Background color="rgba(148, 163, 184, 0.08)" gap={28} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>

        <Card className="h-fit">
          <CardHeader>
            <div className="flex items-center justify-between gap-2 mb-1">
              <Badge variant="default" className="font-mono text-[10px]">
                {LAYER_STYLES[selected.layer].tag}
              </Badge>
              <span className="font-mono text-[10px] text-text-muted">{selected.statusNote}</span>
            </div>
            <CardTitle className="text-base">{selected.label}</CardTitle>
            <CardDescription className="leading-relaxed">{selected.description}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <div>
              <h4 className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                <FileCode2 className="h-3.5 w-3.5" />
                Source Module
              </h4>
              <code className="block rounded border border-border-default bg-bg-base px-2.5 py-1.5 font-mono text-[11px] text-text-secondary break-all">
                {selected.modulePath}
              </code>
            </div>

            <div>
              <h4 className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-status-success">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Controls &amp; Guarantees
              </h4>
              <ul className="space-y-1.5">
                {selected.controls.map((c, idx) => (
                  <li
                    key={idx}
                    className="rounded border border-border-subtle bg-bg-base/50 px-3 py-2 leading-relaxed text-text-secondary"
                  >
                    {c}
                  </li>
                ))}
              </ul>
            </div>

            {selected.limitations && selected.limitations.length > 0 && (
              <div>
                <h4 className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-status-warning">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Documented Limitations
                </h4>
                <ul className="space-y-1.5">
                  {selected.limitations.map((lim, idx) => (
                    <li
                      key={idx}
                      className="rounded border border-status-warning-border/40 bg-status-warning-bg/35 px-3 py-2 leading-relaxed text-text-primary"
                    >
                      {lim}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Quick Component Index */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:grid-cols-5 lg:grid-cols-7">
        {Object.values(ARCHITECTURE_COMPONENTS).map((comp) => (
          <button
            key={comp.id}
            type="button"
            onClick={() => setSelectedId(comp.id)}
            className={cn(
              'rounded border px-2.5 py-2 text-left text-[11px] transition-colors cursor-pointer',
              selectedId === comp.id
                ? 'border-accent bg-accent-muted text-text-primary'
                : 'border-border-default bg-bg-surface text-text-secondary hover:border-border-strong hover:text-text-primary',
            )}
          >
            <p className="font-medium truncate">{comp.label}</p>
            <p className="font-mono text-[9px] text-text-muted truncate">{comp.shortRole}</p>
          </button>
        ))}
      </div>
    </PageShell>
  );
}
