export type NodeActionType =
  | 'TRIGGER_INCIDENT'
  | 'ENRICH_THREAT_INTEL'
  | 'CONDITION_IF'
  | 'ACTION_BLOCK_IP'
  | 'ACTION_NOTIFY';

export interface PlaybookNodeData {
  label: string;
  actionType: NodeActionType;
  config: {
    provider?: 'virustotal' | 'abuseipdb' | 'hybrid';
    operator?: '>' | '>=' | '==' | 'contains';
    field?: string;
    threshold?: number | string;
    firewallTarget?: string;
    durationMinutes?: number;
    channel?: 'slack' | 'discord';
    messageTemplate?: string;
  };
}

export interface PlaybookNode {
  id: string;
  type?: string;
  position: { x: number; y: number };
  data: PlaybookNodeData;
}

export interface PlaybookEdge {
  id: string;
  source: string;
  target: string;
  sourceHandle?: string | null;
  label?: string;
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  triggerType: string;
  active: boolean;
  nodes: PlaybookNode[];
  edges: PlaybookEdge[];
  updatedAt: string;
}

export interface IncidentPayload {
  title: string;
  sourceIp: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  indicatorType: 'ip' | 'domain' | 'hash';
  rawLog?: string;
}

export interface ExecutionStepLog {
  stepIndex: number;
  nodeId: string;
  nodeLabel: string;
  actionType: NodeActionType;
  status: 'SUCCESS' | 'SKIPPED' | 'FAILED';
  durationMs: number;
  output: Record<string, any>;
  timestamp: string;
}

export interface PlaybookExecution {
  executionId: string;
  playbookId: string;
  playbookName: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  incident: IncidentPayload;
  startedAt: string;
  finishedAt?: string;
  steps: ExecutionStepLog[];
}

export interface BlockedIpEntry {
  ip: string;
  reason: string;
  firewallTarget: string;
  blockedAt: string;
  expiresInMinutes: number;
  executionId: string;
}
