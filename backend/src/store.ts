import { BlockedIpEntry, Playbook, PlaybookExecution } from './types';

const DEFAULT_PLAYBOOK: Playbook = {
  id: 'pb-malicious-ip-containment',
  name: 'Auto-Contención de IP Maliciosa (Threat Intel -> Firewall -> Slack)',
  description:
    'Enriquece la IP atacante mediante VirusTotal/AbuseIPDB. Si el puntaje de abuso supera 75, bloquea la IP en el firewall perimetral y alerta al canal #soc-alerts.',
  triggerType: 'MALICIOUS_IP_ALERT',
  active: true,
  updatedAt: new Date().toISOString(),
  nodes: [
    {
      id: 'node-1',
      type: 'soarNode',
      position: { x: 60, y: 160 },
      data: {
        label: '1. Alerta IP Sospechosa',
        actionType: 'TRIGGER_INCIDENT',
        config: {},
      },
    },
    {
      id: 'node-2',
      type: 'soarNode',
      position: { x: 330, y: 160 },
      data: {
        label: '2. Consultar Threat Intel',
        actionType: 'ENRICH_THREAT_INTEL',
        config: {
          provider: 'hybrid',
        },
      },
    },
    {
      id: 'node-3',
      type: 'soarNode',
      position: { x: 610, y: 160 },
      data: {
        label: '3. IF AbuseScore >= 75',
        actionType: 'CONDITION_IF',
        config: {
          field: 'abuseConfidenceScore',
          operator: '>=',
          threshold: 75,
        },
      },
    },
    {
      id: 'node-4',
      type: 'soarNode',
      position: { x: 910, y: 70 },
      data: {
        label: '4. Bloquear en Firewall',
        actionType: 'ACTION_BLOCK_IP',
        config: {
          firewallTarget: 'Edge-FW-01 (iptables/PaloAlto)',
          durationMinutes: 1440,
        },
      },
    },
    {
      id: 'node-5',
      type: 'soarNode',
      position: { x: 1190, y: 70 },
      data: {
        label: '5. Notificar #soc-alerts',
        actionType: 'ACTION_NOTIFY',
        config: {
          channel: 'slack',
          messageTemplate:
            '🚨 [SOAR Auto-Containment] IP {{ip}} bloqueada en {{firewallTarget}} (AbuseScore: {{abuseConfidenceScore}}/100, ISP: {{isp}}).',
        },
      },
    },
    {
      id: 'node-6',
      type: 'soarNode',
      position: { x: 910, y: 260 },
      data: {
        label: '4B. Registrar Falso Positivo',
        actionType: 'ACTION_NOTIFY',
        config: {
          channel: 'discord',
          messageTemplate:
            'ℹ️ [SOAR Triage] IP {{ip}} evaluada sin bloqueo (AbuseScore: {{abuseConfidenceScore}}/100).',
        },
      },
    },
  ],
  edges: [
    { id: 'e1-2', source: 'node-1', target: 'node-2' },
    { id: 'e2-3', source: 'node-2', target: 'node-3' },
    { id: 'e3-4', source: 'node-3', target: 'node-4', sourceHandle: 'true', label: 'TRUE' },
    { id: 'e4-5', source: 'node-4', target: 'node-5' },
    { id: 'e3-6', source: 'node-3', target: 'node-6', sourceHandle: 'false', label: 'FALSE' },
  ],
};

class SoarMemoryStore {
  private playbooks: Map<string, Playbook> = new Map();
  private executions: PlaybookExecution[] = [];
  private blockedIps: BlockedIpEntry[] = [];

  constructor() {
    this.playbooks.set(DEFAULT_PLAYBOOK.id, DEFAULT_PLAYBOOK);
  }

  getAllPlaybooks(): Playbook[] {
    return Array.from(this.playbooks.values());
  }

  getPlaybook(id: string): Playbook | undefined {
    return this.playbooks.get(id);
  }

  savePlaybook(pb: Playbook): Playbook {
    const updated = { ...pb, updatedAt: new Date().toISOString() };
    this.playbooks.set(updated.id, updated);
    return updated;
  }

  addExecution(exec: PlaybookExecution): void {
    this.executions.unshift(exec);
    if (this.executions.length > 50) {
      this.executions.pop();
    }
  }

  updateExecution(executionId: string, patch: Partial<PlaybookExecution>): void {
    const idx = this.executions.findIndex((e) => e.executionId === executionId);
    if (idx !== -1) {
      this.executions[idx] = { ...this.executions[idx], ...patch };
    }
  }

  getExecutions(): PlaybookExecution[] {
    return this.executions;
  }

  getExecutionById(executionId: string): PlaybookExecution | undefined {
    return this.executions.find((e) => e.executionId === executionId);
  }

  blockIp(entry: BlockedIpEntry): void {
    const existingIdx = this.blockedIps.findIndex((b) => b.ip === entry.ip);
    if (existingIdx !== -1) {
      this.blockedIps[existingIdx] = entry;
    } else {
      this.blockedIps.unshift(entry);
    }
  }

  unblockIp(ip: string): boolean {
    const before = this.blockedIps.length;
    this.blockedIps = this.blockedIps.filter((b) => b.ip !== ip);
    return this.blockedIps.length < before;
  }

  getBlockedIps(): BlockedIpEntry[] {
    return this.blockedIps;
  }
}

export const store = new SoarMemoryStore();
