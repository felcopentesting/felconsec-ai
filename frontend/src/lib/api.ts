// API client for FelconSec backend
import type { AgentType, Finding, GraphData, Model, Report, ScanSession, Target } from '@/types/api';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api';

let authToken: string | null = null;

export function setToken(token: string | null) {
  authToken = token;
  if (token) {
    localStorage.setItem('felconsec_token', token);
  } else {
    localStorage.removeItem('felconsec_token');
  }
}

export function getToken(): string | null {
  if (!authToken) {
    authToken = localStorage.getItem('felconsec_token');
  }
  return authToken;
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (!res.ok) {
    const error = await res.json().catch(() => ({ message: res.statusText }));
    throw new Error(error.message || `HTTP ${res.status}`);
  }

  return res.json();
}

// Auth
export async function login(username: string, password: string) {
  const res = await request<{ access_token: string; refresh_token: string }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
  setToken(res.access_token);
  return res;
}

// Targets
export async function createTarget(domain: string, tags?: string[]) {
  return request<Target>('/targets', {
    method: 'POST',
    body: JSON.stringify({ domain, tags }),
  });
}

export async function listTargets() {
  return request<{ targets: Target[] }>('/targets');
}

export async function getTarget(id: string) {
  return request<Target>(`/targets/${id}`);
}

// Scan Sessions
export async function startScan(target: string, workflow = 'full-audit', model = 'big-pickle') {
  return request<{ session_id: string; status: string }>('/scan', {
    method: 'POST',
    body: JSON.stringify({ target, workflow, model }),
  });
}

export async function listSessions() {
  return request<{ sessions: ScanSession[] }>('/sessions');
}

export async function getSession(id: string) {
  return request<ScanSession>(`/sessions/${id}`);
}

export async function cancelSession(id: string) {
  return request<{ status: string }>(`/sessions/${id}/cancel`, { method: 'POST' });
}

// Agents
export async function listAgents() {
  return request<{ agents: AgentType[] }>('/agents');
}

export async function updateAgentConfig(agentType: string, config: Partial<AgentType>) {
  return request<AgentType>(`/agents/${agentType}`, {
    method: 'PATCH',
    body: JSON.stringify(config),
  });
}

// Models
export async function listModels() {
  return request<{ models: Model[] }>('/models');
}

// Reports
export async function getReport(sessionId: string) {
  return request<Report>(`/reports/${sessionId}`);
}

export async function listReports() {
  return request<{ reports: Array<{ session_id: string; target: string; status: string; created_at: number }> }>('/reports');
}

// Knowledge Graph
export async function getKnowledgeGraph(sessionId: string) {
  return request<GraphData>(`/knowledge-graph/${sessionId}`);
}

// WebSocket
export function connectWebSocket(): WebSocket {
  const wsUrl = process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8000/ws';
  return new WebSocket(wsUrl);
}
