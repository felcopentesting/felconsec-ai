import { useState, useEffect } from 'react';
import { Finding, Credential } from '../../shared/types';

interface Props {
  sessionId: string;
}

export function FindingsBoard({ sessionId }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [activeTab, setActiveTab] = useState<'findings' | 'creds'>('findings');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 3000); // Poll for updates
    return () => clearInterval(interval);
  }, [sessionId]);

  const loadData = async () => {
    try {
      const [f, c] = await Promise.all([
        window.pentestTriad.getFindings(sessionId),
        window.pentestTriad.getCredentials(sessionId)
      ]);
      setFindings(f);
      setCredentials(c);
    } catch (err) {
      console.error('Failed to load data:', err);
    }
  };

  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sortedFindings = [...findings].sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const severityCounts = findings.reduce((acc, f) => {
    acc[f.severity] = (acc[f.severity] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  return (
    <div className="flex flex-col h-full bg-gray-900">
      {/* Header */}
      <div className="px-3 py-2 border-b border-gray-800">
        <div className="flex items-center justify-between mb-2">
          <span className="text-xs font-semibold text-rose-400 uppercase tracking-wider">Findings</span>
          <span className="text-[10px] text-gray-500">{findings.length} total</span>
        </div>

        {/* Severity Summary */}
        <div className="flex gap-1">
          {(['critical', 'high', 'medium', 'low', 'info'] as const).map(sev => (
            <div key={sev} className={`flex-1 text-center py-0.5 rounded text-[9px] font-bold ${
              severityCounts[sev] ? `severity-${sev}` : 'bg-gray-800 text-gray-600'
            }`}>
              {sev[0].toUpperCase()}: {severityCounts[sev] || 0}
            </div>
          ))}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-gray-800">
        <button
          onClick={() => setActiveTab('findings')}
          className={`flex-1 py-1.5 text-[10px] font-semibold uppercase transition-all ${
            activeTab === 'findings' ? 'text-rose-400 border-b-2 border-rose-400' : 'text-gray-500'
          }`}
        >
          Findings
        </button>
        <button
          onClick={() => setActiveTab('creds')}
          className={`flex-1 py-1.5 text-[10px] font-semibold uppercase transition-all ${
            activeTab === 'creds' ? 'text-amber-400 border-b-2 border-amber-400' : 'text-gray-500'
          }`}
        >
          Creds ({credentials.length})
        </button>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto">
        {activeTab === 'findings' ? (
          <div className="divide-y divide-gray-800">
            {sortedFindings.length === 0 ? (
              <div className="p-4 text-center text-[10px] text-gray-600">
                No findings yet.\nRun tools to discover vulnerabilities.
              </div>
            ) : (
              sortedFindings.map(finding => (
                <div
                  key={finding.id}
                  onClick={() => setSelectedFinding(selectedFinding?.id === finding.id ? null : finding)}
                  className={`p-3 cursor-pointer hover:bg-gray-850 transition-all ${
                    selectedFinding?.id === finding.id ? 'bg-gray-850 border-l-2 border-rose-400' : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className={`text-[9px] px-1 py-0.5 rounded font-bold uppercase shrink-0 severity-${finding.severity}`}>
                      {finding.severity}
                    </span>
                    <span className="text-[10px] text-gray-500 shrink-0">{finding.tool}</span>
                  </div>
                  <div className="mt-1 text-[11px] font-medium text-gray-200 leading-tight">
                    {finding.title}
                  </div>
                  {selectedFinding?.id === finding.id && (
                    <div className="mt-2 space-y-2">
                      <p className="text-[10px] text-gray-400 leading-relaxed">{finding.description}</p>
                      {finding.evidence && (
                        <div className="p-2 rounded bg-gray-950 border border-gray-800">
                          <div className="text-[9px] text-gray-500 mb-1">Evidence:</div>
                          <pre className="text-[10px] text-gray-300 whitespace-pre-wrap break-all">{finding.evidence}</pre>
                        </div>
                      )}
                      {finding.cwe && (
                        <div className="text-[10px] text-gray-500">CWE: {finding.cwe}</div>
                      )}
                      {finding.cvss && (
                        <div className="text-[10px] text-gray-500">CVSS: {finding.cvss}</div>
                      )}
                      <div className="text-[9px] text-gray-600">
                        Phase: {finding.phase} | {new Date(finding.createdAt).toLocaleTimeString()}
                      </div>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        ) : (
          <div className="divide-y divide-gray-800">
            {credentials.length === 0 ? (
              <div className="p-4 text-center text-[10px] text-gray-600">
                No credentials discovered yet.
              </div>
            ) : (
              credentials.map(cred => (
                <div key={cred.id} className="p-3">
                  <div className="text-[10px] font-bold text-amber-400">{cred.service}</div>
                  {cred.username && <div className="text-[10px] text-gray-300">User: {cred.username}</div>}
                  {cred.password && <div className="text-[10px] text-gray-300">Pass: {cred.password}</div>}
                  {cred.hash && <div className="text-[10px] text-gray-500 truncate">Hash: {cred.hash}</div>}
                  <div className="text-[9px] text-gray-600 mt-1">Source: {cred.source}</div>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
}
