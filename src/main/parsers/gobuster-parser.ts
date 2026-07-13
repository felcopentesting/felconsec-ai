import { ParsedFinding, ParsedAsset, ToolOutput } from './index';

export function parseGobusterOutput(raw: string): ToolOutput {
  const findings: ParsedFinding[] = [];
  const assets: ParsedAsset[] = [];

  // Parse directory discoveries
  const dirRegex = /\/([^\s]+)\s+\(Status:\s*(\d+)\)\s+\[Size:\s*(\d+)\]/gm;
  let match;
  while ((match = dirRegex.exec(raw)) !== null) {
    const path = match[1];
    const status = parseInt(match[2]);
    const size = parseInt(match[3]);

    assets.push({
      type: 'endpoint',
      value: `/${path}`,
      source: 'gobuster',
      metadata: { status, size }
    });

    // Interesting paths
    const interesting = ['admin', 'login', 'api', 'config', 'backup', '.env', 'wp-admin', 'phpmyadmin', 'manager'];
    if (interesting.some(i => path.toLowerCase().includes(i))) {
      findings.push({
        type: 'information-disclosure',
        title: `Sensitive path discovered: /${path}`,
        description: `Gobuster found a potentially sensitive endpoint at /${path} (HTTP ${status})`,
        severity: status === 200 ? 'medium' : 'low',
        evidence: match[0],
        metadata: { path, status, size }
      });
    }

    // API detection
    if (path.toLowerCase().includes('api') || path.toLowerCase().includes('swagger') || path.toLowerCase().includes('graphql')) {
      assets.push({
        type: 'api',
        value: `/${path}`,
        source: 'gobuster',
        metadata: { status, size, apiType: 'unknown' }
      });
    }
  }

  return {
    tool: 'gobuster',
    raw,
    findings,
    assets,
    summary: `Discovered ${assets.filter(a => a.type === 'endpoint').length} endpoints, ${assets.filter(a => a.type === 'api').length} API paths, ${findings.length} sensitive paths`
  };
}
