export interface ParsedFinding {
  type: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  evidence: string;
  metadata?: Record<string, any>;
}

export interface ParsedAsset {
  type: 'domain' | 'subdomain' | 'ip' | 'port' | 'service' | 'tech' | 'endpoint' | 'api';
  value: string;
  source: string;
  metadata?: Record<string, any>;
}

export interface ToolOutput {
  tool: string;
  raw: string;
  findings: ParsedFinding[];
  assets: ParsedAsset[];
  summary: string;
}

export * from './nmap-parser';
export * from './gobuster-parser';
export * from './whois-parser';
export * from './dns-parser';
export * from './nikto-parser';
export * from './sslscan-parser';
export * from './whatweb-parser';
export * from './generic-parser';
