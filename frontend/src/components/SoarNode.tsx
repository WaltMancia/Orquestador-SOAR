import React from 'react';
import { Handle, Position, NodeProps } from '@xyflow/react';
import {
  Zap,
  Search,
  GitFork,
  ShieldBan,
  BellRing,
} from 'lucide-react';
import { NodeActionType, PlaybookNodeData } from '../types';

const NODE_STYLES: Record<
  NodeActionType,
  { border: string; badge: string; icon: React.ReactNode; tag: string }
> = {
  TRIGGER_INCIDENT: {
    border: 'border-sky-500/60',
    badge: 'bg-sky-500/15 text-sky-400',
    icon: <Zap className="w-4 h-4 text-sky-400" />,
    tag: 'TRIGGER',
  },
  ENRICH_THREAT_INTEL: {
    border: 'border-indigo-500/60',
    badge: 'bg-indigo-500/15 text-indigo-400',
    icon: <Search className="w-4 h-4 text-indigo-400" />,
    tag: 'ENRICHMENT',
  },
  CONDITION_IF: {
    border: 'border-amber-500/60',
    badge: 'bg-amber-500/15 text-amber-400',
    icon: <GitFork className="w-4 h-4 text-amber-400" />,
    tag: 'LOGIC IF/ELSE',
  },
  ACTION_BLOCK_IP: {
    border: 'border-rose-500/60',
    badge: 'bg-rose-500/15 text-rose-400',
    icon: <ShieldBan className="w-4 h-4 text-rose-400" />,
    tag: 'CONTAINMENT',
  },
  ACTION_NOTIFY: {
    border: 'border-emerald-500/60',
    badge: 'bg-emerald-500/15 text-emerald-400',
    icon: <BellRing className="w-4 h-4 text-emerald-400" />,
    tag: 'NOTIFICATION',
  },
};

export function SoarNode({ data, selected }: NodeProps) {
  const nodeData = data as PlaybookNodeData;
  const style = NODE_STYLES[nodeData.actionType] || NODE_STYLES.TRIGGER_INCIDENT;

  return (
    <div
      className={`w-60 rounded-xl bg-slate-900 border-2 ${style.border} ${
        selected ? 'ring-2 ring-white/40' : ''
      } shadow-xl transition`}
    >
      {nodeData.actionType !== 'TRIGGER_INCIDENT' && (
        <Handle
          type="target"
          position={Position.Left}
          className="!w-3 !h-3 !bg-slate-300 !border-2 !border-slate-900"
        />
      )}

      <div className="p-3 space-y-2">
        <div className="flex items-center justify-between">
          <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${style.badge}`}>
            {style.tag}
          </span>
          {style.icon}
        </div>
        <p className="text-xs font-semibold text-white leading-snug">{nodeData.label}</p>

        {nodeData.actionType === 'ENRICH_THREAT_INTEL' && (
          <p className="text-[11px] text-slate-400 font-mono">
            Provider: {nodeData.config.provider || 'hybrid'}
          </p>
        )}
        {nodeData.actionType === 'CONDITION_IF' && (
          <p className="text-[11px] text-amber-300 font-mono">
            {nodeData.config.field} {nodeData.config.operator} {nodeData.config.threshold}
          </p>
        )}
        {nodeData.actionType === 'ACTION_BLOCK_IP' && (
          <p className="text-[11px] text-rose-300 font-mono truncate">
            FW: {nodeData.config.firewallTarget || 'Edge-FW-01'}
          </p>
        )}
        {nodeData.actionType === 'ACTION_NOTIFY' && (
          <p className="text-[11px] text-emerald-300 font-mono uppercase">
            Canal: {nodeData.config.channel || 'slack'}
          </p>
        )}
      </div>

      {nodeData.actionType === 'CONDITION_IF' ? (
        <>
          <Handle
            type="source"
            position={Position.Right}
            id="true"
            style={{ top: '32%' }}
            className="!w-3 !h-3 !bg-emerald-400 !border-2 !border-slate-900"
          />
          <Handle
            type="source"
            position={Position.Right}
            id="false"
            style={{ top: '72%' }}
            className="!w-3 !h-3 !bg-rose-400 !border-2 !border-slate-900"
          />
        </>
      ) : (
        <Handle
          type="source"
          position={Position.Right}
          className="!w-3 !h-3 !bg-slate-300 !border-2 !border-slate-900"
        />
      )}
    </div>
  );
}
