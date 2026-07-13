// Type definitions for the FelconSec API
export interface AgentType {
  id: string;
  name: string;
  icon: string;
  description: string;
  model: string;
  provider: string;
  enabled: boolean;
  params: Record<string, unknown>;
}

export interface Model {
  id: string;
  name: string;
  provider: string;
}

export interface Target {
  id: string;
  domain: string;
  status: string;
  created_at: number;
  tags: string[];
  sessions: string[];
}

export interface Finding {
  id?: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  description?: string;
  cvss?: number;
  cwe?: string;
  reproduction?: string;
  impact?: string;
  likelihood?: string;
  patch?: string;
  tool_name?: string;
  target?: string;
  timestamp?: number;
  evidence?: string;
  references?: string[];
}

export interface ScanSession {
  id: string;
  target: string;
  workflow: string;
  model: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  progress: number;
  findings: Finding[];
  agents: Record<string, { type: string; status: string; findings_count: number; duration: number }>;
  created_at: number;
  completed_at: number | null;
  error: string | null;
}

export interface Report {
  session_id: string;
  target: string;
  workflow: string;
  status: string;
  executive_summary: string;
  findings: Finding[];
  findings_count: number;
  severity_breakdown: Record<string, number>;
}

export interface GraphData {
  nodes: Array<{ id: string; label: string; type: string; severity?: string; status?: string }>;
  edges: Array<{ source: string; target: string; label: string }>;
}
