/**
 * Integraciones externas (VirusTotal, AbuseIPDB, Slack/Discord, Firewall simulado).
 * Si existen API keys reales en variables de entorno, consulta las APIs reales;
 * de lo contrario, ejecuta simulación determinista de alta fidelidad para demos.
 */

export interface ThreatIntelResult {
  ip: string;
  provider: string;
  mode: 'LIVE_API' | 'SIMULATED_INTEL';
  abuseConfidenceScore: number;
  maliciousEngines: number;
  totalEngines: number;
  country: string;
  isp: string;
  tags: string[];
}

const KNOWN_MALICIOUS_SIMULATION: Record<string, Partial<ThreatIntelResult>> = {
  '185.220.101.42': {
    abuseConfidenceScore: 98,
    maliciousEngines: 19,
    totalEngines: 90,
    country: 'DE',
    isp: 'Tor Exit Node / Zwiebelfreunde',
    tags: ['tor-exit', 'bruteforce', 'c2-scanner'],
  },
  '45.155.205.233': {
    abuseConfidenceScore: 92,
    maliciousEngines: 14,
    totalEngines: 90,
    country: 'RU',
    isp: 'Stark Industries Solutions Ltd.',
    tags: ['ssh-scanner', 'exploit-attempt'],
  },
  '8.8.8.8': {
    abuseConfidenceScore: 0,
    maliciousEngines: 0,
    totalEngines: 90,
    country: 'US',
    isp: 'Google LLC',
    tags: ['clean', 'dns-resolver'],
  },
};

export async function queryThreatIntelligence(
  ip: string,
  provider: 'virustotal' | 'abuseipdb' | 'hybrid' = 'hybrid'
): Promise<ThreatIntelResult> {
  const vtKey = process.env.VIRUSTOTAL_API_KEY;
  const abuseKey = process.env.ABUSEIPDB_API_KEY;

  // 1. Consulta real a AbuseIPDB si hay clave configurada
  if ((provider === 'abuseipdb' || provider === 'hybrid') && abuseKey) {
    try {
      const res = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
        headers: {
          Key: abuseKey,
          Accept: 'application/json',
        },
      });
      if (res.ok) {
        const json: any = await res.json();
        const d = json.data;
        return {
          ip,
          provider: 'AbuseIPDB',
          mode: 'LIVE_API',
          abuseConfidenceScore: d.abuseConfidenceScore ?? 0,
          maliciousEngines: Math.round((d.abuseConfidenceScore ?? 0) / 5),
          totalEngines: 90,
          country: d.countryCode || 'UNKNOWN',
          isp: d.isp || 'Unknown ISP',
          tags: d.usageType ? [d.usageType] : ['live-lookup'],
        };
      }
    } catch {
      // Fallback a simulación si falla la red
    }
  }

  // 2. Consulta real a VirusTotal v3 si hay clave configurada
  if ((provider === 'virustotal' || provider === 'hybrid') && vtKey) {
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
        headers: { 'x-apikey': vtKey },
      });
      if (res.ok) {
        const json: any = await res.json();
        const stats = json.data?.attributes?.last_analysis_stats || {};
        const malicious = (stats.malicious || 0) + (stats.suspicious || 0);
        const total = Object.values(stats).reduce((a: number, b: any) => a + Number(b || 0), 0) || 90;
        return {
          ip,
          provider: 'VirusTotal v3',
          mode: 'LIVE_API',
          abuseConfidenceScore: Math.min(100, malicious * 6),
          maliciousEngines: malicious,
          totalEngines: total,
          country: json.data?.attributes?.country || 'UNKNOWN',
          isp: json.data?.attributes?.as_owner || 'Unknown ASN',
          tags: json.data?.attributes?.tags || ['virustotal-v3'],
        };
      }
    } catch {
      // Fallback a simulación
    }
  }

  // 3. Simulación determinista para entorno de laboratorio/portafolio
  await new Promise((r) => setTimeout(r, 350));

  if (KNOWN_MALICIOUS_SIMULATION[ip]) {
    const preset = KNOWN_MALICIOUS_SIMULATION[ip];
    return {
      ip,
      provider: provider.toUpperCase(),
      mode: 'SIMULATED_INTEL',
      abuseConfidenceScore: preset.abuseConfidenceScore!,
      maliciousEngines: preset.maliciousEngines!,
      totalEngines: preset.totalEngines!,
      country: preset.country!,
      isp: preset.isp!,
      tags: preset.tags!,
    };
  }

  // Heurística determinista según octetos para IPs arbitrarias
  const octets = ip.split('.').map((n) => parseInt(n, 10) || 0);
  const isPrivate =
    octets[0] === 10 ||
    (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
    (octets[0] === 192 && octets[1] === 168);

  if (isPrivate) {
    return {
      ip,
      provider: provider.toUpperCase(),
      mode: 'SIMULATED_INTEL',
      abuseConfidenceScore: 5,
      maliciousEngines: 0,
      totalEngines: 90,
      country: 'LAN',
      isp: 'Internal Private Network (RFC 1918)',
      tags: ['internal-asset'],
    };
  }

  const pseudoScore = ((octets[0] * 7 + octets[3] * 13) % 85) + 15;
  return {
    ip,
    provider: provider.toUpperCase(),
    mode: 'SIMULATED_INTEL',
    abuseConfidenceScore: pseudoScore,
    maliciousEngines: Math.max(1, Math.round(pseudoScore / 6)),
    totalEngines: 90,
    country: pseudoScore > 70 ? 'CN' : 'NL',
    isp: pseudoScore > 70 ? 'Bulletproof Hosting AS49505' : 'Cloud VPS Provider',
    tags: pseudoScore > 70 ? ['botnet', 'malicious-scanner'] : ['suspicious-traffic'],
  };
}

export async function sendChatNotification(
  channel: 'slack' | 'discord',
  message: string
): Promise<{ delivered: boolean; mode: 'WEBHOOK_LIVE' | 'SIMULATED_WEBHOOK'; channel: string }> {
  const webhookUrl =
    channel === 'slack' ? process.env.SLACK_WEBHOOK_URL : process.env.DISCORD_WEBHOOK_URL;

  if (webhookUrl) {
    try {
      const payload = channel === 'slack' ? { text: message } : { content: message };
      const res = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        return { delivered: true, mode: 'WEBHOOK_LIVE', channel };
      }
    } catch {
      // Fallback
    }
  }

  await new Promise((r) => setTimeout(r, 200));
  return { delivered: true, mode: 'SIMULATED_WEBHOOK', channel };
}
