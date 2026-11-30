export type NodeActionType =
  | 'TRIGGER_INCIDENT'
  | 'ENRICH_THREAT_INTEL'
  | 'CONDITION_IF'
  | 'ACTION_BLOCK_IP'
  | 'ACTION_NOTIFY';

export interface PlaybookNodeData extends Record<string, unknown> {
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
  incident: {
    title: string;
    sourceIp: string;
    severity: string;
  };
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
