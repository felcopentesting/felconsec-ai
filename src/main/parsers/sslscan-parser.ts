import { ParsedFinding, ParsedAsset, ToolOutput } from './index';

export function parseSSLScanOutput(raw: string): ToolOutput {
  const findings: ParsedFinding[] = [];
  const assets: ParsedAsset[] = [];

  // Parse certificate info
  const certMatch = raw.match(/Subject:\s*(.+)/);
  if (certMatch) {
    assets.push({ type: 'tech', value: certMatch[1].trim(), source: 'sslscan', metadata: { category: 'certificate' } });
  }

  // Weak protocols
  const weakProtos = ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1'];
  weakProtos.forEach(proto => {
    if (raw.includes(`Enabled`)) {
      const regex = new RegExp(`${proto}.*Enabled`, 'i');
      if (regex.test(raw)) {
        findings.push({
          type: 'misconfiguration',
          title: `Weak Protocol: ${proto}`,
          description: `Target supports deprecated ${proto} protocol`,
          severity: proto === 'SSLv2' || proto === 'SSLv3' ? 'high' : 'medium',
          evidence: `${proto} is enabled`,
          metadata: { protocol: proto }
        });
      }
    }
  });

  // Weak ciphers
  const weakCiphers = ['RC4', 'DES', 'MD5', 'NULL', 'EXP', 'EXPORT'];
  weakCiphers.forEach(cipher => {
    if (raw.includes(cipher)) {
      findings.push({
        type: 'misconfiguration',
        title: `Weak Cipher: ${cipher}`,
        description: `Target supports weak cipher suite containing ${cipher}`,
        severity: 'medium',
        evidence: `Cipher containing ${cipher} found`,
        metadata: { cipher }
      });
    }
  });

  // Heartbleed
  if (raw.includes('Heartbleed') && !raw.includes('not vulnerable')) {
    findings.push({
      type: 'vulnerability',
      title: 'Heartbleed (CVE-2014-0160)',
      description: 'Target is vulnerable to Heartbleed information disclosure',
      severity: 'critical',
      evidence: 'Heartbleed detected in sslscan output',
      metadata: { cve: 'CVE-2014-0160' }
    });
  }

  return {
    tool: 'sslscan',
    raw,
    findings,
    assets,
    summary: `${findings.length} SSL/TLS issues found, certificate: ${certMatch?.[1] || 'unknown'}`
  };
}
