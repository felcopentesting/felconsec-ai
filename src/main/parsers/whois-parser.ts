import { ParsedAsset, ToolOutput } from './index';

export function parseWhoisOutput(raw: string): ToolOutput {
  const assets: ParsedAsset[] = [];

  // Parse organization
  const orgMatch = raw.match(/Registrant Organization:\s*(.+)/i);
  if (orgMatch) {
    assets.push({ type: 'tech', value: orgMatch[1].trim(), source: 'whois', metadata: { category: 'organization' } });
  }

  // Parse netblocks / IP ranges
  const netblockRegex = /NetRange:\s*(\S+\s+-\s+\S+)/gm;
  let match;
  while ((match = netblockRegex.exec(raw)) !== null) {
    assets.push({ type: 'ip', value: match[1].trim(), source: 'whois', metadata: { type: 'netblock' } });
  }

  // Parse name servers
  const nsRegex = /Name Server:\s*(\S+)/gm;
  while ((match = nsRegex.exec(raw)) !== null) {
    assets.push({ type: 'domain', value: match[1].trim(), source: 'whois', metadata: { type: 'nameserver' } });
  }

  // Parse emails
  const emailRegex = /[\w.-]+@[\w.-]+\.\w+/g;
  const emails = [...raw.matchAll(emailRegex)].map(m => m[0]);
  emails.forEach(email => {
    assets.push({ type: 'tech', value: email, source: 'whois', metadata: { category: 'contact' } });
  });

  return {
    tool: 'whois',
    raw,
    findings: [],
    assets,
    summary: `Found ${assets.length} asset records from WHOIS`
  };
}
