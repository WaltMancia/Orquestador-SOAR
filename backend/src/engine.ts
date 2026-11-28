import { queryThreatIntelligence, sendChatNotification } from './integrations';
import { store } from './store';
import {
  ExecutionStepLog,
  IncidentPayload,
  Playbook,
  PlaybookNode,
} from './types';

function interpolateTemplate(template: string, context: Record<string, any>): string {
  return template.replace(/\{\{(\w+)\}\}/g, (_, key) => {
    return context[key] !== undefined ? String(context[key]) : `{{${key}}}`;
  });
}

function evaluateCondition(
  actualValue: any,
  operator: string = '>=',
  threshold: any = 75
): boolean {
  const numActual = Number(actualValue);
  const numThreshold = Number(threshold);

  switch (operator) {
    case '>':
      return numActual > numThreshold;
    case '>=':
      return numActual >= numThreshold;
    case '==':
      return String(actualValue) === String(threshold);
    case 'contains':
      return String(actualValue).toLowerCase().includes(String(threshold).toLowerCase());
    default:
      return false;
  }
}

export async function executePlaybookGraph(
  executionId: string,
  playbook: Playbook,
  incident: IncidentPayload
): Promise<ExecutionStepLog[]> {
  const steps: ExecutionStepLog[] = [];
  const context: Record<string, any> = {
    ip: incident.sourceIp,
    severity: incident.severity,
    title: incident.title,
    abuseConfidenceScore: 0,
    maliciousEngines: 0,
    isp: 'Unknown',
    country: 'Unknown',
    firewallTarget: 'Edge-FW-01',
  };

  // Encontrar el nodo inicial (TRIGGER_INCIDENT o primer nodo sin aristas entrantes)
  const targetIds = new Set(playbook.edges.map((e) => e.target));
  let currentNode: PlaybookNode | undefined =
    playbook.nodes.find((n) => n.data.actionType === 'TRIGGER_INCIDENT') ||
    playbook.nodes.find((n) => !targetIds.has(n.id));

  const visited = new Set<string>();
  let stepCounter = 1;

  while (currentNode && !visited.has(currentNode.id)) {
    visited.add(currentNode.id);
    const stepStart = Date.now();
    const { actionType, label, config } = currentNode.data;
    let output: Record<string, any> = {};
    let branchResult: boolean | null = null;

    if (actionType === 'TRIGGER_INCIDENT') {
      output = {
        receivedIncident: incident.title,
        sourceIp: incident.sourceIp,
        severity: incident.severity,
      };
    } else if (actionType === 'ENRICH_THREAT_INTEL') {
      const intel = await queryThreatIntelligence(incident.sourceIp, config.provider || 'hybrid');
      context.abuseConfidenceScore = intel.abuseConfidenceScore;
      context.maliciousEngines = intel.maliciousEngines;
      context.isp = intel.isp;
      context.country = intel.country;
      output = intel;
    } else if (actionType === 'CONDITION_IF') {
      const field = config.field || 'abuseConfidenceScore';
      const operator = config.operator || '>=';
      const threshold = config.threshold ?? 75;
      const actualVal = context[field];
      branchResult = evaluateCondition(actualVal, operator, threshold);
      output = {
        evaluatedExpression: `${field} (${actualVal}) ${operator} ${threshold}`,
        matched: branchResult,
        selectedBranch: branchResult ? 'TRUE' : 'FALSE',
      };
    } else if (actionType === 'ACTION_BLOCK_IP') {
      const fwTarget = config.firewallTarget || 'Edge-FW-01';
      const duration = config.durationMinutes || 1440;
      context.firewallTarget = fwTarget;

      store.blockIp({
        ip: incident.sourceIp,
        reason: `${incident.title} (Score: ${context.abuseConfidenceScore}/100)`,
        firewallTarget: fwTarget,
        blockedAt: new Date().toISOString(),
        expiresInMinutes: duration,
        executionId,
      });

      output = {
        action: 'FIREWALL_DROP_RULE_ADDED',
        blockedIp: incident.sourceIp,
        firewallTarget: fwTarget,
        ttlMinutes: duration,
      };
    } else if (actionType === 'ACTION_NOTIFY') {
      const channel = config.channel || 'slack';
      const rawMsg =
        config.messageTemplate ||
        `[SentinelSOAR] Incidente procesado para IP {{ip}} (AbuseScore: {{abuseConfidenceScore}}).`;
      const finalMsg = interpolateTemplate(rawMsg, context);
      const notifyRes = await sendChatNotification(channel, finalMsg);
      output = {
        ...notifyRes,
        renderedMessage: finalMsg,
      };
    }

    const logEntry: ExecutionStepLog = {
      stepIndex: stepCounter++,
      nodeId: currentNode.id,
      nodeLabel: label,
      actionType,
      status: 'SUCCESS',
      durationMs: Math.max(1, Date.now() - stepStart),
      output,
      timestamp: new Date().toISOString(),
    };

    steps.push(logEntry);
    store.updateExecution(executionId, { steps: [...steps] });

    // Resolver siguiente arista
    const outgoingEdges = playbook.edges.filter((e) => e.source === currentNode!.id);
    if (outgoingEdges.length === 0) {
      break;
    }

    let nextEdge = outgoingEdges[0];
    if (actionType === 'CONDITION_IF' && branchResult !== null) {
      const expectedHandle = branchResult ? 'true' : 'false';
      const matchedEdge = outgoingEdges.find(
        (e) =>
          e.sourceHandle?.toLowerCase() === expectedHandle ||
          e.label?.toLowerCase() === expectedHandle
      );
      if (!matchedEdge) {
        break;
      }
      nextEdge = matchedEdge;
    }

    currentNode = playbook.nodes.find((n) => n.id === nextEdge.target);
  }

  return steps;
}
