import React, { useCallback, useEffect, useState } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  addEdge,
  useNodesState,
  useEdgesState,
  Connection,
  Edge,
  Node,
} from '@xyflow/react';
import {
  Workflow,
  Play,
  Save,
  ShieldBan,
  Activity,
  Plus,
  Trash2,
  CheckCircle2,
  Clock,
  Cpu,
} from 'lucide-react';
import { SoarNode } from './components/SoarNode';
import {
  BlockedIpEntry,
  NodeActionType,
  PlaybookExecution,
  PlaybookNodeData,
} from './types';

const nodeTypes = {
  soarNode: SoarNode,
};

export default function App() {
  const [playbookId, setPlaybookId] = useState('pb-malicious-ip-containment');
  const [playbookName, setPlaybookName] = useState('');
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  // Estado del simulador de incidentes
  const [incidentTitle, setIncidentTitle] = useState('SSH Brute Force & C2 Callback');
  const [sourceIp, setSourceIp] = useState('185.220.101.42');
  const [severity, setSeverity] = useState<'HIGH' | 'CRITICAL' | 'MEDIUM'>('CRITICAL');

  // Estado operativo (BullMQ executions & Firewall)
  const [executions, setExecutions] = useState<PlaybookExecution[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIpEntry[]>([]);
  const [selectedExecId, setSelectedExecId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [triggering, setTriggering] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  };

  const fetchPlaybook = useCallback(async () => {
    try {
      const res = await fetch('/api/playbooks');
      const list = await res.json();
      if (list.length > 0) {
        const pb = list[0];
        setPlaybookId(pb.id);
        setPlaybookName(pb.name);
        setNodes(pb.nodes);
        setEdges(pb.edges);
      }
    } catch {
      // Silenciar error inicial si backend aún inicia
    }
  }, [setNodes, setEdges]);

  const fetchTelemetry = useCallback(async () => {
    try {
      const [execRes, fwRes] = await Promise.all([
        fetch('/api/executions'),
        fetch('/api/firewall/blocked'),
      ]);
      if (execRes.ok) {
        const execData: PlaybookExecution[] = await execRes.json();
        setExecutions(execData);
        if (!selectedExecId && execData.length > 0) {
          setSelectedExecId(execData[0].executionId);
        }
      }
      if (fwRes.ok) {
        setBlockedIps(await fwRes.json());
      }
    } catch {
      // Ignorar errores transitorios de polling
    }
  }, [selectedExecId]);

  useEffect(() => {
    fetchPlaybook();
    fetchTelemetry();
    const interval = setInterval(fetchTelemetry, 2000);
    return () => clearInterval(interval);
  }, [fetchPlaybook, fetchTelemetry]);

  const onConnect = useCallback(
    (params: Connection) => {
      const label =
        params.sourceHandle === 'true'
          ? 'TRUE'
          : params.sourceHandle === 'false'
          ? 'FALSE'
          : undefined;
      setEdges((eds) => addEdge({ ...params, label }, eds));
    },
    [setEdges]
  );

  const addNodeToCanvas = (actionType: NodeActionType) => {
    const id = `node-${Date.now().toString().slice(-4)}`;
    const defaults: Record<NodeActionType, PlaybookNodeData> = {
      TRIGGER_INCIDENT: {
        label: 'Nuevo Trigger de Alerta',
        actionType: 'TRIGGER_INCIDENT',
        config: {},
      },
      ENRICH_THREAT_INTEL: {
        label: 'Consultar VirusTotal / AbuseIPDB',
        actionType: 'ENRICH_THREAT_INTEL',
        config: { provider: 'hybrid' },
      },
      CONDITION_IF: {
        label: 'IF AbuseScore >= 75',
        actionType: 'CONDITION_IF',
        config: { field: 'abuseConfidenceScore', operator: '>=', threshold: 75 },
      },
      ACTION_BLOCK_IP: {
        label: 'Bloquear IP en Firewall',
        actionType: 'ACTION_BLOCK_IP',
        config: { firewallTarget: 'Edge-FW-01', durationMinutes: 1440 },
      },
      ACTION_NOTIFY: {
        label: 'Enviar Alerta a Slack',
        actionType: 'ACTION_NOTIFY',
        config: {
          channel: 'slack',
          messageTemplate: '🚨 Alerta SOAR para IP {{ip}} (Score: {{abuseConfidenceScore}})',
        },
      },
    };

    const newNode: Node = {
      id,
      type: 'soarNode',
      position: { x: 250 + Math.random() * 180, y: 120 + Math.random() * 150 },
      data: defaults[actionType],
    };

    setNodes((nds) => [...nds, newNode]);
  };

  const handleSavePlaybook = async () => {
    setSaving(true);
    try {
      const res = await fetch('/api/playbooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: playbookId,
          name: playbookName || 'Playbook SOAR Automatizado',
          nodes,
          edges,
        }),
      });
      if (res.ok) {
        showToast('Playbook guardado correctamente en el motor SOAR.');
      }
    } finally {
      setSaving(false);
    }
  };

  const handleTriggerPlaybook = async (e: React.FormEvent) => {
    e.preventDefault();
    setTriggering(true);
    try {
      // Guardar cambios actuales del flujo antes de ejecutar
      await fetch('/api/playbooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: playbookId,
          name: playbookName,
          nodes,
          edges,
        }),
      });

      const res = await fetch(`/api/playbooks/${playbookId}/trigger`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: incidentTitle,
          sourceIp,
          severity,
          indicatorType: 'ip',
        }),
      });

      if (res.ok) {
        const exec: PlaybookExecution = await res.json();
        setSelectedExecId(exec.executionId);
        showToast(`Job ${exec.executionId} encolado en BullMQ/Redis.`);
        fetchTelemetry();
      }
    } finally {
      setTriggering(false);
    }
  };

  const handleUnblockIp = async (ip: string) => {
    const res = await fetch(`/api/firewall/blocked/${encodeURIComponent(ip)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      showToast(`IP ${ip} removida del firewall.`);
      fetchTelemetry();
    }
  };

  const selectedExecution =
    executions.find((e) => e.executionId === selectedExecId) || executions[0] || null;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Navbar */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur px-6 h-16 flex items-center justify-between sticky top-0 z-20">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-500/15 border border-indigo-500/30 rounded-lg">
            <Workflow className="w-6 h-6 text-indigo-400" />
          </div>
          <div>
            <h1 className="font-bold text-lg tracking-tight text-white">
              Sentinel<span className="text-indigo-400">SOAR</span>
            </h1>
            <p className="text-xs text-slate-400">
              Visual Playbook Orchestrator • BullMQ + Redis + React Flow
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {toast && (
            <span className="text-xs bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 px-3 py-1.5 rounded-lg">
              {toast}
            </span>
          )}
          <div className="hidden md:flex items-center gap-2 text-xs text-slate-400 bg-slate-800/80 px-3 py-1.5 rounded-full border border-slate-700">
            <Cpu className="w-3.5 h-3.5 text-indigo-400" />
            <span>Redis Queue Worker Active</span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1600px] w-full mx-auto p-4 lg:p-6 space-y-6">
        {/* Visual Playbook Editor (React Flow) */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
          <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4 bg-slate-900">
            <div className="flex items-center gap-3 flex-1 min-w-[260px]">
              <input
                type="text"
                value={playbookName}
                onChange={(e) => setPlaybookName(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm font-semibold text-white w-full max-w-lg focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => addNodeToCanvas('ENRICH_THREAT_INTEL')}
                className="inline-flex items-center gap-1.5 text-xs bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-300 border border-indigo-500/30 px-2.5 py-1.5 rounded-lg transition"
              >
                <Plus className="w-3.5 h-3.5" /> Threat Intel
              </button>
              <button
                type="button"
                onClick={() => addNodeToCanvas('CONDITION_IF')}
                className="inline-flex items-center gap-1.5 text-xs bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 px-2.5 py-1.5 rounded-lg transition"
              >
                <Plus className="w-3.5 h-3.5" /> Regla IF
              </button>
              <button
                type="button"
                onClick={() => addNodeToCanvas('ACTION_BLOCK_IP')}
                className="inline-flex items-center gap-1.5 text-xs bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 px-2.5 py-1.5 rounded-lg transition"
              >
                <Plus className="w-3.5 h-3.5" /> Bloquear IP
              </button>
              <button
                type="button"
                onClick={() => addNodeToCanvas('ACTION_NOTIFY')}
                className="inline-flex items-center gap-1.5 text-xs bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 px-2.5 py-1.5 rounded-lg transition"
              >
                <Plus className="w-3.5 h-3.5" /> Notificar
              </button>

              <button
                type="button"
                onClick={handleSavePlaybook}
                disabled={saving}
                className="inline-flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-white border border-slate-600 px-3 py-1.5 rounded-lg font-medium transition ml-2"
              >
                <Save className="w-3.5 h-3.5" />
                {saving ? 'Guardando...' : 'Guardar Flujo'}
              </button>
            </div>
          </div>

          <div className="h-[420px] w-full bg-slate-950">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onConnect={onConnect}
              nodeTypes={nodeTypes}
              fitView
              colorMode="dark"
            >
              <Background color="#1e293b" gap={20} />
              <Controls />
              <MiniMap
                nodeColor="#4f46e5"
                maskColor="rgba(2, 6, 23, 0.75)"
                className="!bg-slate-900 !border !border-slate-800"
              />
            </ReactFlow>
          </div>
        </section>

        {/* Bottom 3-Column Operational Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Column 1: Incident Webhook Simulator */}
          <section className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <Play className="w-4 h-4 text-indigo-400" />
              <h2 className="font-semibold text-sm text-white">Simulador de Alerta / Webhook</h2>
            </div>

            <form onSubmit={handleTriggerPlaybook} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Título del Incidente</label>
                <input
                  type="text"
                  value={incidentTitle}
                  onChange={(e) => setIncidentTitle(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-indigo-500"
                  required
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">IP Origen (IOC)</label>
                <input
                  type="text"
                  value={sourceIp}
                  onChange={(e) => setSourceIp(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-indigo-500"
                  required
                />
                <div className="flex flex-wrap gap-1.5 mt-2">
                  <button
                    type="button"
                    onClick={() => {
                      setSourceIp('185.220.101.42');
                      setIncidentTitle('Tor Exit Node C2 Connection');
                    }}
                    className="text-[11px] bg-rose-500/10 text-rose-300 border border-rose-500/20 px-2 py-0.5 rounded hover:bg-rose-500/20"
                  >
                    IP Maliciosa (Score 98)
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSourceIp('8.8.8.8');
                      setIncidentTitle('Outbound DNS Query Spike');
                    }}
                    className="text-[11px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 px-2 py-0.5 rounded hover:bg-emerald-500/20"
                  >
                    IP Limpia (Score 0)
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Severidad</label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as any)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-indigo-500"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
              </div>

              <button
                type="submit"
                disabled={triggering}
                className="w-full inline-flex items-center justify-center gap-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold py-2.5 px-4 rounded-lg text-xs transition shadow-lg shadow-indigo-600/20"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                {triggering ? 'Encolando en Redis...' : 'Disparar Playbook (BullMQ)'}
              </button>
            </form>
          </section>

          {/* Column 2: BullMQ Execution Audit Trail */}
          <section className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-400" />
                <h2 className="font-semibold text-sm text-white">Traza de Ejecución Asíncrona</h2>
              </div>
              {executions.length > 0 && (
                <select
                  value={selectedExecution?.executionId || ''}
                  onChange={(e) => setSelectedExecId(e.target.value)}
                  className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs font-mono text-slate-200"
                >
                  {executions.map((ex) => (
                    <option key={ex.executionId} value={ex.executionId}>
                      {ex.executionId} ({ex.incident.sourceIp})
                    </option>
                  ))}
                </select>
              )}
            </div>

            {!selectedExecution ? (
              <div className="text-center py-10 text-xs text-slate-500">
                Dispara una alerta simulada para observar la ejecución paso a paso del worker.
              </div>
            ) : (
              <div className="space-y-3 max-h-[340px] overflow-y-auto pr-1">
                <div className="flex items-center justify-between text-xs bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="font-mono text-indigo-400">{selectedExecution.executionId}</span>
                  <span className="text-slate-400">{selectedExecution.incident.sourceIp}</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-semibold">
                    {selectedExecution.status}
                  </span>
                </div>

                {selectedExecution.steps.map((step) => (
                  <div
                    key={step.nodeId}
                    className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-xs font-semibold text-white">{step.nodeLabel}</span>
                      </div>
                      <span className="text-[11px] font-mono text-slate-500 flex items-center gap-1">
                        <Clock className="w-3 h-3" /> {step.durationMs}ms
                      </span>
                    </div>
                    <pre className="text-[11px] font-mono text-slate-300 bg-slate-900/90 p-2 rounded overflow-x-auto">
                      {JSON.stringify(step.output, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Column 3: Simulated Perimeter Firewall State */}
          <section className="lg:col-span-3 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <ShieldBan className="w-4 h-4 text-rose-400" />
                <h2 className="font-semibold text-sm text-white">Firewall Blocklist</h2>
              </div>
              <span className="text-xs font-mono bg-rose-500/15 text-rose-400 px-2 py-0.5 rounded">
                {blockedIps.length}
              </span>
            </div>

            {blockedIps.length === 0 ? (
              <div className="text-center py-10 text-xs text-slate-500">
                Ninguna IP bloqueada actualmente.
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[340px] overflow-y-auto">
                {blockedIps.map((entry) => (
                  <div
                    key={entry.ip}
                    className="bg-slate-950 border border-rose-500/25 rounded-lg p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-rose-400">{entry.ip}</span>
                      <button
                        onClick={() => handleUnblockIp(entry.ip)}
                        title="Desbloquear IP"
                        className="text-slate-500 hover:text-slate-200 transition"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-300">{entry.reason}</p>
                    <p className="text-[10px] font-mono text-slate-500">
                      Target: {entry.firewallTarget} • {entry.executionId}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
