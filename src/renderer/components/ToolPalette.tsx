import { useState } from 'react';

interface Props {
  onRunTool: (tool: string, args: string[]) => void;
  target: string;
  disabled: boolean;
}

interface ToolDef {
  name: string;
  label: string;
  category: string;
  defaultArgs: string[];
  description: string;
}

const TOOLS: ToolDef[] = [
  { name: 'nmap', label: 'Nmap Scan', category: 'Recon', defaultArgs: ['-sV', '-sC', '-O'], description: 'Service detection and OS fingerprinting' },
  { name: 'nmap', label: 'Nmap Quick', category: 'Recon', defaultArgs: ['-sS', '-T4', '--top-ports', '1000'], description: 'Fast SYN scan of top 1000 ports' },
  { name: 'gobuster', label: 'Gobuster Dir', category: 'Recon', defaultArgs: ['dir', '-w', '/usr/share/wordlists/dirb/common.txt'], description: 'Directory brute-forcing' },
  { name: 'ffuf', label: 'FFUF Fuzz', category: 'Recon', defaultArgs: ['-w', '/usr/share/wordlists/dirb/common.txt', '-mc', '200,301,302'], description: 'Fast web fuzzer' },
  { name: 'nikto', label: 'Nikto Scan', category: 'Recon', defaultArgs: ['-h'], description: 'Web vulnerability scanner' },
  { name: 'whatweb', label: 'WhatWeb', category: 'Recon', defaultArgs: ['-a', '3'], description: 'Web technology fingerprinting' },
  { name: 'wafw00f', label: 'WAF Detect', category: 'Recon', defaultArgs: [], description: 'Web Application Firewall detection' },
  { name: 'sqlmap', label: 'SQLMap', category: 'Vuln', defaultArgs: ['--batch', '--level=2', '--risk=1'], description: 'SQL injection detection' },
  { name: 'sslscan', label: 'SSL Scan', category: 'Vuln', defaultArgs: ['--no-failed'], description: 'SSL/TLS configuration analysis' },
  { name: 'enum4linux', label: 'Enum4Linux', category: 'Recon', defaultArgs: ['-a'], description: 'SMB enumeration' },
  { name: 'wpscan', label: 'WPScan', category: 'Vuln', defaultArgs: ['--enumerate', 'vp,vt,cb,dbe,u'], description: 'WordPress vulnerability scanner' },
  { name: 'curl', label: 'Curl Probe', category: 'Recon', defaultArgs: ['-I', '-L'], description: 'HTTP header and redirect probe' },
];

const CATEGORIES = ['All', 'Recon', 'Vuln'];

export function ToolPalette({ onRunTool, target, disabled }: Props) {
  const [activeCategory, setActiveCategory] = useState('All');
  const [customArgs, setCustomArgs] = useState<Record<string, string>>({});

  const filteredTools = activeCategory === 'All' 
    ? TOOLS 
    : TOOLS.filter(t => t.category === activeCategory);

  const handleRun = (tool: ToolDef) => {
    const argsStr = customArgs[tool.name] || tool.defaultArgs.join(' ');
    const args = argsStr.split(' ').filter(Boolean);
    onRunTool(tool.name, [...args]);
  };

  return (
    <div className="flex flex-col h-2/5 bg-gray-900">
      {/* Header */}
      <div className="px-4 py-2 border-b border-gray-800 flex items-center justify-between">
        <span className="text-xs font-semibold text-amber-400 uppercase tracking-wider">Tool Palette</span>
        <div className="flex gap-1">
          {CATEGORIES.map(cat => (
            <button
              key={cat}
              onClick={() => setActiveCategory(cat)}
              className={`px-2 py-0.5 rounded text-[10px] font-medium transition-all ${
                activeCategory === cat
                  ? 'bg-amber-500/20 text-amber-400'
                  : 'text-gray-500 hover:text-gray-300'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Tools Grid */}
      <div className="flex-1 overflow-y-auto p-3">
        <div className="grid grid-cols-2 gap-2">
          {filteredTools.map((tool, idx) => (
            <div key={`${tool.name}-${idx}`} className="p-2 rounded bg-gray-850 border border-gray-800 hover:border-amber-500/30 transition-all group">
              <div className="flex items-center justify-between mb-1">
                <span className="text-[11px] font-bold text-gray-200">{tool.label}</span>
                <span className="text-[9px] px-1 rounded bg-gray-800 text-gray-500">{tool.category}</span>
              </div>
              <p className="text-[10px] text-gray-500 mb-2 leading-tight">{tool.description}</p>
              <div className="flex gap-1">
                <input
                  type="text"
                  value={customArgs[tool.name] || tool.defaultArgs.join(' ')}
                  onChange={(e) => setCustomArgs(prev => ({ ...prev, [tool.name]: e.target.value }))}
                  placeholder="args..."
                  className="flex-1 px-1.5 py-0.5 bg-gray-950 border border-gray-800 rounded text-[10px] text-gray-300 focus:outline-none focus:border-amber-500/30"
                  disabled={disabled}
                />
                <button
                  onClick={() => handleRun(tool)}
                  disabled={disabled}
                  className="px-2 py-0.5 bg-amber-500/20 hover:bg-amber-500/30 text-amber-400 rounded text-[10px] font-semibold disabled:opacity-30 transition-all"
                >
                  Run
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
