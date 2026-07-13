'use client';

import { useState, useEffect, useCallback, useRef } from 'react';
import type { AgentType, Finding, Model, Report, ScanSession } from '@/types/api';
import * as api from '@/lib/api';

// ── Icons (inline SVG to avoid lucide issues) ─────────────────────────────
const Icons = {
  terminal: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>,
  target: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>,
  shield: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>,
  scan: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M3 3h7v7H3z"/><path d="M14 3h7v7h-7z"/><path d="M3 14h7v7H3z"/><path d="M14 14h7v7h-7z"/></svg>,
  report: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>,
  graph: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="3"/><circle cx="19" cy="5" r="2"/><circle cx="5" cy="5" r="2"/><circle cx="19" cy="19" r="2"/><circle cx="5" cy="19" r="2"/><line x1="12" y1="9" x2="17" y2="7"/><line x1="12" y1="9" x2="7" y2="7"/><line x1="12" y1="15" x2="17" y2="17"/><line x1="12" y1="15" x2="7" y2="17"/><line x1="12" y1="12" x2="19" y2="5"/><line x1="12" y1="12" x2="5" y2="5"/><line x1="12" y1="12" x2="19" y2="19"/><line x1="12" y1="12" x2="5" y2="19"/></svg>,
  settings: <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>,
  play: <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"/></svg>,
  stop: <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12"/></svg>,
  check: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="20 6 9 17 4 12"/></svg>,
  xmark: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>,
  clock: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>,
  danger: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>,
  info: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>,
  sub: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>,
  layers: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>,
};

// ── Severity Badges ────────────────────────────────────────────────────────
function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/30',
    high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
    medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
    low: 'bg-green-500/20 text-green-400 border-green-500/30',
    info: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  };
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-medium border ${colors[severity] || colors.info}`}>
      {severity}
    </span>
  );
}

// ── Login Screen ──────────────────────────────────────────────────────────
function LoginScreen({ onLogin }: { onLogin: () => void }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    const form = e.target as HTMLFormElement;
    const username = (form.elements.namedItem('username') as HTMLInputElement).value;
    const password = (form.elements.namedItem('password') as HTMLInputElement).value;
    try {
      await api.login(username, password);
      onLogin();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-surface-950">
      <div className="w-full max-w-md p-8">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-gradient-to-br from-green-500/20 to-emerald-600/20 border border-green-500/30 mb-4">
            <span className="text-3xl text-green-400">{Icons.shield}</span>
          </div>
          <h1 className="text-3xl font-bold text-white">FelconSec AI</h1>
          <p className="text-surface-400 mt-2">Offensive Security Platform</p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm text-surface-400 mb-1">Username</label>
            <input name="username" type="text" required
              className="w-full px-4 py-2.5 bg-surface-900 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50 focus:ring-1 focus:ring-green-500/30"
              placeholder="admin"
            />
          </div>
          <div>
            <label className="block text-sm text-surface-400 mb-1">Password</label>
            <input name="password" type="password" required
              className="w-full px-4 py-2.5 bg-surface-900 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50 focus:ring-1 focus:ring-green-500/30"
              placeholder="••••••••"
            />
          </div>
          {error && <p className="text-red-400 text-sm">{error}</p>}
          <button type="submit" disabled={loading}
            className="w-full py-2.5 bg-green-600 hover:bg-green-500 text-white rounded-lg font-medium transition-colors disabled:opacity-50"
          >
            {loading ? 'Authenticating...' : 'Enter Platform'}
          </button>
        </form>
      </div>
    </div>
  );
}

// ── Sidebar ────────────────────────────────────────────────────────────────
const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: Icons.shield },
  { id: 'scans', label: 'Scans', icon: Icons.scan },
  { id: 'agents', label: 'Agents', icon: Icons.layers },
  { id: 'targets', label: 'Targets', icon: Icons.target },
  { id: 'reports', label: 'Reports', icon: Icons.report },
  { id: 'graph', label: 'Attack Graph', icon: Icons.graph },
  { id: 'terminal', label: 'Terminal', icon: Icons.terminal },
];

function Sidebar({ active, setActive, onLogout }: { active: string; setActive: (s: string) => void; onLogout: () => void }) {
  return (
    <div className="w-56 bg-surface-900 border-r border-surface-800 flex flex-col h-screen">
      <div className="p-4 border-b border-surface-800">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-green-500/30 to-emerald-600/30 border border-green-500/30 flex items-center justify-center">
            <span className="text-green-400 text-xs">{Icons.shield}</span>
          </div>
          <div>
            <h2 className="text-sm font-bold text-white">FelconSec</h2>
            <p className="text-xs text-surface-500">AI Platform</p>
          </div>
        </div>
      </div>

      <nav className="flex-1 p-2 space-y-1">
        {NAV_ITEMS.map((item) => (
          <button key={item.id} onClick={() => setActive(item.id)}
            className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm transition-colors ${
              active === item.id
                ? 'bg-green-500/10 text-green-400 border border-green-500/20'
                : 'text-surface-400 hover:bg-surface-800 hover:text-surface-200'
            }`}
          >
            <span className="w-4 h-4">{item.icon}</span>
            {item.label}
          </button>
        ))}
      </nav>

      <div className="p-3 border-t border-surface-800">
        <button onClick={onLogout} className="w-full flex items-center gap-2 px-3 py-2 text-sm text-surface-500 hover:text-red-400 rounded-lg hover:bg-surface-800 transition-colors">
          {Icons.xmark}
          Logout
        </button>
      </div>
    </div>
  );
}

// ── Terminal Component ─────────────────────────────────────────────────────
function TerminalPanel({ logs, maxLines = 200 }: { logs: string[]; maxLines?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [logs]);

  return (
    <div ref={ref} className="terminal bg-black/80 rounded-lg p-3 font-mono text-xs leading-relaxed h-full overflow-y-auto" style={{ scrollBehavior: 'smooth' }}>
      {logs.length === 0 ? (
        <span className="text-surface-600">Waiting for output...</span>
      ) : (
        logs.slice(-maxLines).map((line, i) => {
          const isError = line.includes('ERROR') || line.includes('error');
          const isSuccess = line.includes('COMPLETED') || line.includes('✓') || line.includes('200');
          const isWarning = line.includes('WARN') || line.includes('warning');
          const color = isError ? 'text-red-400' : isSuccess ? 'text-green-400' : isWarning ? 'text-yellow-400' : 'text-surface-300';
          return <div key={i} className={`${color} whitespace-pre-wrap`}>{line}</div>;
        })
      )}
    </div>
  );
}

// ── Finding Detail Modal ───────────────────────────────────────────────────
function FindingModal({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={onClose}>
      <div className="bg-surface-900 border border-surface-700 rounded-xl w-full max-w-2xl max-h-[80vh] overflow-y-auto mx-4" onClick={e => e.stopPropagation()}>
        <div className="p-6 space-y-4">
          <div className="flex items-start justify-between">
            <div className="flex items-center gap-3">
              <SeverityBadge severity={finding.severity} />
              <h3 className="text-lg font-semibold text-white">{finding.title}</h3>
            </div>
            <button onClick={onClose} className="text-surface-500 hover:text-white p-1">{Icons.xmark}</button>
          </div>
          {finding.description && <p className="text-surface-300 text-sm">{finding.description}</p>}
          {finding.cvss && (
            <div className="flex gap-4">
              <div><span className="text-surface-500 text-xs">CVSS</span><p className="text-white font-mono">{finding.cvss.toFixed(1)}</p></div>
              {finding.cwe && <div><span className="text-surface-500 text-xs">CWE</span><p className="text-white font-mono">{finding.cwe}</p></div>}
            </div>
          )}
          {finding.reproduction && (
            <div><h4 className="text-sm font-medium text-green-400 mb-1">Reproduction</h4><pre className="text-xs text-surface-300 bg-surface-950 p-3 rounded-lg overflow-x-auto">{finding.reproduction}</pre></div>
          )}
          {finding.evidence && (
            <div><h4 className="text-sm font-medium text-green-400 mb-1">Evidence</h4><pre className="text-xs text-surface-300 bg-surface-950 p-3 rounded-lg overflow-x-auto">{finding.evidence}</pre></div>
          )}
          {finding.impact && (
            <div><h4 className="text-sm font-medium text-yellow-400 mb-1">Impact</h4><p className="text-sm text-surface-300">{finding.impact}</p></div>
          )}
          {finding.patch && (
            <div><h4 className="text-sm font-medium text-blue-400 mb-1">Remediation</h4><p className="text-sm text-surface-300">{finding.patch}</p></div>
          )}
          <div className="flex gap-2 text-xs text-surface-500 pt-2 border-t border-surface-800">
            <span>Tool: {finding.tool_name || 'N/A'}</span>
            <span>Target: {finding.target || 'N/A'}</span>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Dashboard Tab ──────────────────────────────────────────────────────────
function DashboardTab({ sessions, agents }: { sessions: ScanSession[]; agents: AgentType[] }) {
  const activeScans = sessions.filter(s => s.status === 'running');
  const completedScans = sessions.filter(s => s.status === 'completed');
  const totalFindings = sessions.reduce((sum, s) => sum + (s.findings?.length || 0), 0);
  const severityCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  sessions.forEach(s => s.findings?.forEach(f => { severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1; }));

  return (
    <div className="space-y-6">
      {/* Stats */}
      <div className="grid grid-cols-5 gap-4">
        {[
          { label: 'Active Scans', value: activeScans.length, color: 'border-l-green-500', icon: Icons.shield },
          { label: 'Completed', value: completedScans.length, color: 'border-l-blue-500', icon: Icons.check },
          { label: 'Total Findings', value: totalFindings, color: 'border-l-yellow-500', icon: Icons.danger },
          { label: 'Critical', value: severityCounts.critical, color: 'border-l-red-500' },
          { label: 'High', value: severityCounts.high, color: 'border-l-orange-500' },
        ].map((stat, i) => (
          <div key={i} className={`bg-surface-900 border border-surface-800 rounded-lg p-4 ${stat.color} border-l-4`}>
            <div className="flex items-center justify-between">
              <span className="text-surface-400 text-xs">{stat.label}</span>
              {stat.icon && <span className="text-surface-600">{stat.icon}</span>}
            </div>
            <p className="text-2xl font-bold text-white mt-1">{stat.value}</p>
          </div>
        ))}
      </div>

      {/* Severity breakdown */}
      <div className="bg-surface-900 border border-surface-800 rounded-lg p-4">
        <h3 className="text-sm font-medium text-surface-300 mb-3">Finding Severity Breakdown</h3>
        <div className="space-y-2">
          {['critical', 'high', 'medium', 'low', 'info'].map(sev => {
            const count = severityCounts[sev] || 0;
            const colors: Record<string, string> = { critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-yellow-500', low: 'bg-green-500', info: 'bg-blue-500' };
            const maxCount = Math.max(...Object.values(severityCounts), 1);
            return (
              <div key={sev} className="flex items-center gap-3">
                <span className="w-16 text-xs text-surface-400 capitalize">{sev}</span>
                <div className="flex-1 h-3 bg-surface-800 rounded-full overflow-hidden">
                  <div className={`h-full ${colors[sev]} rounded-full transition-all duration-500`} style={{ width: `${(count / maxCount) * 100}%` }} />
                </div>
                <span className="text-xs text-surface-400 w-8 text-right">{count}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Recent sessions */}
      <div>
        <h3 className="text-sm font-medium text-surface-300 mb-3">Recent Scans</h3>
        <div className="space-y-2">
          {sessions.length === 0 ? (
            <p className="text-surface-500 text-sm">No scans yet. Start one from the Scans tab.</p>
          ) : sessions.slice(0, 5).map(s => (
            <div key={s.id} className="bg-surface-900 border border-surface-800 rounded-lg p-3 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className={`w-2 h-2 rounded-full ${s.status === 'running' ? 'bg-green-400 animate-pulse' : s.status === 'completed' ? 'bg-blue-400' : s.status === 'failed' ? 'bg-red-400' : 'bg-surface-500'}`} />
                <div>
                  <p className="text-sm text-white font-medium">{s.target}</p>
                  <p className="text-xs text-surface-500">{s.workflow} • {new Date(s.created_at * 1000).toLocaleString()}</p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <span className={`text-xs font-medium px-2 py-0.5 rounded ${s.status === 'completed' ? 'bg-blue-500/20 text-blue-400' : s.status === 'running' ? 'bg-green-500/20 text-green-400' : s.status === 'failed' ? 'bg-red-500/20 text-red-400' : 'bg-surface-800 text-surface-400'}`}>
                  {s.status}
                </span>
                <span className="text-xs text-surface-500">{s.findings?.length || 0} findings</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Agent cards */}
      <div>
        <h3 className="text-sm font-medium text-surface-300 mb-3">Agent Pipeline</h3>
        <div className="grid grid-cols-6 gap-2">
          {agents.map(a => (
            <div key={a.id} className="bg-surface-900 border border-surface-800 rounded-lg p-3 text-center">
              <div className="text-xl mb-1">{a.icon}</div>
              <p className="text-xs text-surface-300 font-medium">{a.name}</p>
              <p className={`text-xs ${a.enabled ? 'text-green-500' : 'text-surface-600'}`}>
                {a.enabled ? a.model?.substring(0, 12) || 'ready' : 'disabled'}
              </p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ── Scans Tab ──────────────────────────────────────────────────────────────
function ScansTab({ sessions, onStartScan, onCancel, onRefresh, loading }: {
  sessions: ScanSession[];
  onStartScan: (target: string, workflow: string, model: string) => void;
  onCancel: (id: string) => void;
  onRefresh: () => void;
  loading: boolean;
}) {
  const [target, setTarget] = useState('');
  const [workflow, setWorkflow] = useState('full-audit');
  const [model, setModel] = useState('big-pickle');
  const models: Model[] = [
    { id: 'big-pickle', name: 'Big Pickle', provider: 'hermes' },
    { id: 'gpt-4o', name: 'GPT-4o', provider: 'openai' },
    { id: 'claude-sonnet-4', name: 'Claude Sonnet 4', provider: 'openai' },
  ];

  const handleStart = (e: React.FormEvent) => {
    e.preventDefault();
    if (target.trim()) onStartScan(target.trim(), workflow, model);
  };

  return (
    <div className="space-y-6">
      {/* New scan */}
      <div className="bg-surface-900 border border-surface-800 rounded-lg p-5">
        <h2 className="text-lg font-semibold text-white mb-4">New Scan</h2>
        <form onSubmit={handleStart} className="space-y-4">
          <div className="flex gap-4">
            <div className="flex-1">
              <label className="block text-xs text-surface-400 mb-1">Target</label>
              <input value={target} onChange={e => setTarget(e.target.value)} placeholder="example.com" required
                className="w-full px-3 py-2 bg-surface-800 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50"
              />
            </div>
            <div className="w-44">
              <label className="block text-xs text-surface-400 mb-1">Workflow</label>
              <select value={workflow} onChange={e => setWorkflow(e.target.value)}
                className="w-full px-3 py-2 bg-surface-800 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50"
              >
                <option value="full-audit">Full Audit</option>
                <option value="web-quick">Web Quick</option>
                <option value="api-audit">API Audit</option>
                <option value="deep-dive">Deep Dive</option>
              </select>
            </div>
            <div className="w-44">
              <label className="block text-xs text-surface-400 mb-1">Model</label>
              <select value={model} onChange={e => setModel(e.target.value)}
                className="w-full px-3 py-2 bg-surface-800 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50"
              >
                {models.map(m => <option key={m.id} value={m.id}>{m.name}</option>)}
              </select>
            </div>
          </div>
          <button type="submit" disabled={loading || !target.trim()}
            className="flex items-center gap-2 px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded-lg font-medium transition-colors disabled:opacity-50"
          >
            {Icons.play}
            {loading ? 'Starting...' : 'Start Scan'}
          </button>
        </form>
      </div>

      {/* Session list */}
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">Scan Sessions</h2>
        <button onClick={onRefresh} className="text-xs text-surface-400 hover:text-white px-3 py-1 rounded bg-surface-800 hover:bg-surface-700 transition-colors">
          Refresh
        </button>
      </div>

      <div className="space-y-2">
        {sessions.length === 0 ? (
          <div className="text-center py-12 text-surface-500">
            <p className="text-lg mb-1">{Icons.scan}</p>
            <p>No scan sessions yet. Enter a target above to begin.</p>
          </div>
        ) : sessions.map(s => (
          <div key={s.id} className="bg-surface-900 border border-surface-800 rounded-lg p-4 transition-colors hover:border-surface-700">
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium text-white">{s.target}</span>
                <SeverityBadge severity={s.status === 'running' ? 'info' : s.status === 'completed' ? 'low' : s.status === 'failed' ? 'high' : 'medium'} />
              </div>
              <div className="flex items-center gap-2">
                {(s.status === 'running') && (
                  <button onClick={() => onCancel(s.id)} className="flex items-center gap-1 text-xs text-red-400 hover:text-red-300 px-2 py-1 rounded bg-red-500/10">
                    {Icons.stop}
                    Cancel
                  </button>
                )}
                <span className="text-xs text-surface-500">{s.workflow}</span>
              </div>
            </div>

            {/* Progress bar */}
            <div className="flex items-center gap-3 mb-2">
              <div className="flex-1 h-1.5 bg-surface-800 rounded-full overflow-hidden">
                <div className={`h-full rounded-full transition-all duration-700 ${
                  s.status === 'completed' ? 'bg-blue-500' : s.status === 'failed' ? 'bg-red-500' : 'bg-green-500'
                }`} style={{ width: `${s.progress}%` }} />
              </div>
              <span className="text-xs text-surface-400 w-10 text-right">{s.progress.toFixed(0)}%</span>
            </div>

            {/* Agent progress */}
            {s.status === 'running' && Object.keys(s.agents).length > 0 && (
              <div className="flex gap-1 mb-2 flex-wrap">
                {Object.entries(s.agents).map(([key, a]) => (
                  <span key={key} className={`text-xs px-1.5 py-0.5 rounded ${
                    a.status === 'completed' ? 'bg-green-500/20 text-green-400' :
                    a.status === 'running' ? 'bg-blue-500/20 text-blue-400 animate-pulse' :
                    'bg-surface-800 text-surface-500'
                  }`}>
                    {a.type}
                  </span>
                ))}
              </div>
            )}

            <div className="flex items-center gap-3 text-xs text-surface-500">
              <span>{s.findings?.length || 0} findings</span>
              <span>{new Date(s.created_at * 1000).toLocaleString()}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Agents Tab ─────────────────────────────────────────────────────────────
function AgentsTab({ agents, onUpdate }: { agents: AgentType[]; onUpdate: (id: string, cfg: Partial<AgentType>) => void }) {
  const models: Model[] = [
    { id: 'big-pickle', name: 'Big Pickle', provider: 'hermes' },
    { id: 'gpt-4o', name: 'GPT-4o', provider: 'openai' },
    { id: 'claude-sonnet-4', name: 'Claude Sonnet 4', provider: 'openai' },
    { id: 'gpt-4o-mini', name: 'GPT-4o Mini', provider: 'openai' },
  ];

  return (
    <div className="grid grid-cols-3 gap-4">
      {agents.map(a => (
        <div key={a.id} className="bg-surface-900 border border-surface-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <span className="text-2xl">{a.icon}</span>
              <div>
                <h3 className="text-sm font-semibold text-white">{a.name}</h3>
                <p className="text-xs text-surface-500">{a.id}</p>
              </div>
            </div>
            <label className="relative inline-flex items-center cursor-pointer">
              <input type="checkbox" checked={a.enabled} onChange={e => onUpdate(a.id, { enabled: e.target.checked })}
                className="sr-only peer"
              />
              <div className="w-9 h-5 bg-surface-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-green-600" />
            </label>
          </div>
          <p className="text-xs text-surface-400 mb-3">{a.description}</p>
          <select value={a.model} onChange={e => onUpdate(a.id, { model: e.target.value })}
            className="w-full px-2 py-1.5 bg-surface-800 border border-surface-700 rounded text-xs text-white focus:outline-none focus:border-green-500/50"
          >
            {models.map(m => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
        </div>
      ))}
    </div>
  );
}

// ── Reports Tab ────────────────────────────────────────────────────────────
function ReportsTab({ reports }: { reports: Array<{ session_id: string; target: string; status: string; created_at: number }> }) {
  const [selectedReport, setSelectedReport] = useState<Report | null>(null);

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-white">Security Reports</h2>
      {reports.length === 0 ? (
        <div className="text-center py-12 text-surface-500">
          <p>No reports yet. Complete a scan to generate one.</p>
        </div>
      ) : reports.map(r => (
        <div key={r.session_id} className="bg-surface-900 border border-surface-800 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-white">{r.target}</p>
              <p className="text-xs text-surface-500">{r.status} • {new Date(r.created_at * 1000).toLocaleString()}</p>
            </div>
            <button onClick={() => api.getReport(r.session_id).then(setSelectedReport)}
              className="text-xs text-green-400 hover:text-green-300 px-3 py-1.5 bg-green-500/10 rounded-lg"
            >
              View Report
            </button>
          </div>
        </div>
      ))}

      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={() => setSelectedReport(null)}>
          <div className="bg-surface-900 border border-surface-700 rounded-xl w-full max-w-3xl max-h-[85vh] overflow-y-auto mx-4" onClick={e => e.stopPropagation()}>
            <div className="p-6 space-y-4">
              <div className="flex items-start justify-between">
                <div>
                  <h2 className="text-xl font-bold text-white">Security Assessment Report</h2>
                  <p className="text-sm text-surface-400">Target: {selectedReport.target}</p>
                </div>
                <button onClick={() => setSelectedReport(null)} className="text-surface-500 hover:text-white">{Icons.xmark}</button>
              </div>
              <div className="p-4 bg-surface-800 rounded-lg">
                <h3 className="text-sm font-medium text-green-400 mb-2">Executive Summary</h3>
                <p className="text-sm text-surface-300">{selectedReport.executive_summary}</p>
              </div>
              <div className="flex gap-2">
                {Object.entries(selectedReport.severity_breakdown).filter(([, v]) => v > 0).map(([sev, count]) => (
                  <span key={sev} className="px-3 py-1 rounded-lg text-xs">
                    <SeverityBadge severity={sev} /> {count}
                  </span>
                ))}
              </div>
              <div>
                <h3 className="text-sm font-medium text-surface-300 mb-2">Findings ({selectedReport.findings.length})</h3>
                <div className="space-y-2">
                  {selectedReport.findings.map((f, i) => (
                    <div key={i} className="p-3 bg-surface-800 rounded-lg flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="text-sm text-white">{f.title}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Graph Tab ──────────────────────────────────────────────────────────────
function GraphTab({ sessions }: { sessions: ScanSession[] }) {
  const [graphData, setGraphData] = useState<api.GraphData | null>(null);
  const [loading, setLoading] = useState(false);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  const loadGraph = async (sessionId: string) => {
    setLoading(true);
    try {
      const data = await api.getKnowledgeGraph(sessionId);
      setGraphData(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  // Render graph on canvas
  useEffect(() => {
    if (!graphData || !canvasRef.current) return;
    const canvas = canvasRef.current;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const W = rect.width;
    const H = rect.height;

    ctx.clearRect(0, 0, W, H);

    // Layout nodes in a tree
    const nodePositions: Record<string, { x: number; y: number }> = {};
    const nodes = graphData.nodes;
    const rootIdx = nodes.findIndex(n => n.type === 'target');
    if (rootIdx >= 0) {
      nodePositions[nodes[rootIdx].id] = { x: W / 2, y: 40 };
    }

    // Simple radial layout
    const agentNodes = nodes.filter(n => n.type === 'agent');
    const findingNodes = nodes.filter(n => n.type === 'finding');

    agentNodes.forEach((n, i) => {
      const angle = (i / agentNodes.length) * Math.PI * 2 - Math.PI / 2;
      const radius = Math.min(W, H) * 0.28;
      nodePositions[n.id] = { x: W / 2 + Math.cos(angle) * radius, y: 80 + Math.sin(angle) * radius };
    });

    findingNodes.forEach((n, i) => {
      const angle = (i / Math.max(findingNodes.length, 1)) * Math.PI * 2;
      const radius = Math.min(W, H) * 0.42;
      nodePositions[n.id] = { x: W / 2 + Math.cos(angle) * radius, y: 80 + Math.sin(angle) * radius };
    });

    // Draw edges
    graphData.edges.forEach(e => {
      const from = nodePositions[e.source];
      const to = nodePositions[e.target];
      if (!from || !to) return;
      ctx.beginPath();
      ctx.moveTo(from.x, from.y);
      ctx.lineTo(to.x, to.y);
      ctx.strokeStyle = 'rgba(51, 65, 85, 0.5)';
      ctx.lineWidth = 1;
      ctx.stroke();
    });

    // Draw nodes
    nodes.forEach(n => {
      const pos = nodePositions[n.id];
      if (!pos) return;

      const colors: Record<string, string> = {
        target: '#22c55e', agent: '#3b82f6', finding: '#f97316',
        critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6',
      };

      const color = n.severity ? colors[n.severity] || '#64748b' : colors[n.type] || '#64748b';
      const radius = n.type === 'target' ? 8 : n.type === 'agent' ? 6 : 4;

      ctx.beginPath();
      ctx.arc(pos.x, pos.y, radius, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();

      // Label
      ctx.fillStyle = '#94a3b8';
      ctx.font = '10px Inter, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(n.label.substring(0, 20), pos.x, pos.y + radius + 12);
    });

    // Title
    ctx.fillStyle = '#64748b';
    ctx.font = '11px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(
      `${nodes.length} nodes • ${graphData.edges.length} edges`,
      W / 2, H - 10
    );
  }, [graphData]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">Attack Graph</h2>
        <div className="flex items-center gap-2">
          <select onChange={e => e.target.value && loadGraph(e.target.value)}
            className="px-3 py-1.5 bg-surface-800 border border-surface-700 rounded text-xs text-white"
          >
            <option value="">Select session...</option>
            {sessions.map(s => <option key={s.id} value={s.id}>{s.target}</option>)}
          </select>
        </div>
      </div>

      <div className="bg-surface-900 border border-surface-800 rounded-lg relative" style={{ height: '500px' }}>
        {graphData ? (
          <canvas ref={canvasRef} className="w-full h-full" />
        ) : (
          <div className="absolute inset-0 flex items-center justify-center text-surface-500">
            <div className="text-center">
              <p className="text-4xl mb-2">{Icons.graph}</p>
              <p className="text-sm">{loading ? 'Loading...' : 'Select a session to view the attack graph'}</p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Main Application ───────────────────────────────────────────────────────
export default function App() {
  const [authenticated, setAuthenticated] = useState(!!api.getToken());
  const [activeTab, setActiveTab] = useState('dashboard');
  const [sessions, setSessions] = useState<ScanSession[]>([]);
  const [agents, setAgents] = useState<AgentType[]>([]);
  const [reports, setReports] = useState<api.ReportSummary[]>([]);
  const [logs, setLogs] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  // ── Load initial data ──────────────────────────────────────────────────
  const loadData = useCallback(async () => {
    try {
      const [sData, aData, rData] = await Promise.all([
        api.listSessions().catch(() => ({ sessions: [] })),
        api.listAgents().catch(() => ({ agents: [] })),
        api.listReports().catch(() => ({ reports: [] })),
      ]);
      setSessions(sData.sessions);
      setAgents(aData.agents);
      setReports(rData.reports);
    } catch (err) {
      console.error('Failed to load data:', err);
    }
  }, []);

  useEffect(() => {
    if (authenticated) {
      loadData();
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] FelconSec AI initialized. Assets loaded: scanning...`]);
    }
  }, [authenticated, loadData]);

  // ── WebSocket ──────────────────────────────────────────────────────────
  useEffect(() => {
    if (!authenticated) return;
    const connect = () => {
      try {
        const ws = api.connectWebSocket();
        ws.onopen = () => setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] WebSocket connected`]);
        ws.onmessage = (e) => {
          try {
            const msg = JSON.parse(e.data);
            setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ${msg.source}: ${msg.type} — ${JSON.stringify(msg.data).substring(0, 100)}`].slice(-200));
            if (msg.type === 'agent:completed' || msg.type?.startsWith('agent:')) loadData();
          } catch { /* ignore parsing errors */ }
        };
        ws.onclose = () => setTimeout(connect, 5000);
        wsRef.current = ws;
      } catch { /* silent */ }
    };
    connect();
    return () => wsRef.current?.close();
  }, [authenticated, loadData]);

  // ── Actions ────────────────────────────────────────────────────────────
  const handleStartScan = async (target: string, workflow: string, model: string) => {
    setLoading(true);
    try {
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] Starting scan: ${target} [${workflow}] via ${model}`]);
      await api.startScan(target, workflow, model);
      await loadData();
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ✓ Scan queued: ${target}`]);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Scan failed';
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ERROR: ${msg}`]);
    } finally {
      setLoading(false);
    }
  };

  const handleCancelScan = async (id: string) => {
    try {
      await api.cancelSession(id);
      await loadData();
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] Scan cancelled: ${id.substring(0, 8)}...`]);
    } catch (err: unknown) {
      setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ERROR: ${err instanceof Error ? err.message : 'Cancel failed'}`]);
    }
  };

  const handleAgentUpdate = async (agentType: string, cfg: Partial<AgentType>) => {
    try {
      await api.updateAgentConfig(agentType, cfg);
      await loadData();
    } catch (err) {
      console.error(err);
    }
  };

  if (!authenticated) {
    return <LoginScreen onLogin={() => setAuthenticated(true)} />;
  }

  return (
    <div className="flex h-screen overflow-hidden">
      {/* Sidebar */}
      <Sidebar active={activeTab} setActive={setActiveTab} onLogout={() => { api.setToken(null); setAuthenticated(false); }} />

      {/* Main content */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Top bar */}
        <div className="bg-surface-900 border-b border-surface-800 px-6 py-3 flex items-center justify-between">
          <h1 className="text-lg font-semibold text-white capitalize">{activeTab === 'graph' ? 'Attack Graph' : activeTab}</h1>
          <div className="flex items-center gap-3 text-xs text-surface-400">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
              System Active
            </span>
            <span>v1.0.0</span>
          </div>
        </div>

        {/* Content area */}
        <div className="flex-1 overflow-y-auto p-6">
          {activeTab === 'dashboard' && <DashboardTab sessions={sessions} agents={agents} />}
          {activeTab === 'scans' && (
            <ScansTab
              sessions={sessions}
              onStartScan={handleStartScan}
              onCancel={handleCancelScan}
              onRefresh={loadData}
              loading={loading}
            />
          )}
          {activeTab === 'agents' && <AgentsTab agents={agents} onUpdate={handleAgentUpdate} />}
          {activeTab === 'targets' && <TargetsTab />}
          {activeTab === 'reports' && <ReportsTab reports={reports} />}
          {activeTab === 'graph' && <GraphTab sessions={sessions} />}
          {activeTab === 'terminal' && (
            <div className="h-[calc(100vh-160px)]">
              <TerminalPanel logs={logs} />
            </div>
          )}
        </div>

        {/* Bottom terminal bar */}
        <div className="bg-surface-900 border-t border-surface-800 px-4 py-1.5 flex items-center gap-3 text-xs text-surface-500">
          <span className="flex items-center gap-1 text-green-400">
            <span className="w-1.5 h-1.5 rounded-full bg-green-400" />
            {Object.values(sessions).filter(s => s.status === 'running').length} active
          </span>
          <span>{sessions.length} sessions</span>
          <span>{sessions.reduce((s, ses) => s + (ses.findings?.length || 0), 0)} findings</span>
          <span className="flex-1" />
          <span>Click agent icon for config</span>
        </div>
      </div>

      {/* Finding modal */}
      {selectedFinding && <FindingModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />}
    </div>
  );
}

// ── Targets Tab ────────────────────────────────────────────────────────────
function TargetsTab() {
  const [targets, setTargets] = useState<api.Target[]>([]);
  const [domain, setDomain] = useState('');

  const loadTargets = async () => {
    try {
      const data = await api.listTargets();
      setTargets(data.targets);
    } catch { /* ignore */ }
  };

  useEffect(() => { loadTargets(); }, []);

  const addTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain.trim()) return;
    try {
      await api.createTarget(domain.trim());
      setDomain('');
      await loadTargets();
    } catch { /* ignore */ }
  };

  return (
    <div className="space-y-4">
      <form onSubmit={addTarget} className="flex gap-3">
        <input value={domain} onChange={e => setDomain(e.target.value)} placeholder="example.com" required
          className="flex-1 px-3 py-2 bg-surface-900 border border-surface-700 rounded-lg text-white focus:outline-none focus:border-green-500/50"
        />
        <button type="submit" className="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded-lg text-sm font-medium transition-colors">
          Add Target
        </button>
      </form>
      <div className="space-y-2">
        {targets.map(t => (
          <div key={t.id} className="bg-surface-900 border border-surface-800 rounded-lg p-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-white">{t.domain}</span>
              <span className={`text-xs px-1.5 py-0.5 rounded ${t.status === 'scanning' ? 'bg-blue-500/20 text-blue-400' : 'bg-surface-800 text-surface-500'}`}>
                {t.status}
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs text-surface-500">
              <span>{t.sessions?.length || 0} sessions</span>
              <span>{new Date(t.created_at * 1000).toLocaleDateString()}</span>
            </div>
          </div>
        ))}
        {targets.length === 0 && <p className="text-center text-surface-500 py-8 text-sm">No targets registered</p>}
      </div>
    </div>
  );
}
