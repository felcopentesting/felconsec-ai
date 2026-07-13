import { AgentType } from '../hooks/useModelSelection';

interface DashboardLayoutProps {
  leftSidebar: React.ReactNode;
  centerPanel: React.ReactNode;
  rightPanel: React.ReactNode;
  header: React.ReactNode;
  activeAgent: AgentType;
  onOpenSettings?: () => void;
}

export function DashboardLayout({ leftSidebar, centerPanel, rightPanel, header, activeAgent, onOpenSettings }: DashboardLayoutProps) {
  const agentBarColors: Record<AgentType, string> = {
    hermes: 'bg-cyan-500/10 border-cyan-500/30',
    opencode: 'bg-emerald-500/10 border-emerald-500/30',
    openrouter: 'bg-amber-500/10 border-amber-500/30',
  };

  const agentLabels: Record<AgentType, string> = {
    hermes: 'Hermes Agent',
    opencode: 'OpenCode',
    openrouter: 'OpenRouter',
  };

  return (
    <div className="h-screen flex flex-col bg-gray-950 text-gray-100">
      {/* Header bar */}
      {header}

      {/* Agent active indicator + settings */}
      <div className={`px-4 py-1.5 border-b text-[10px] font-medium tracking-wider flex items-center justify-between ${agentBarColors[activeAgent]}`}>
        <span>Active Agent: {agentLabels[activeAgent]}</span>
        <button
          onClick={onOpenSettings}
          className="text-gray-500 hover:text-gray-300 transition-colors"
          title="Model Settings"
        >
          <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
          </svg>
        </button>
      </div>

      {/* 3-column grid */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Sidebar - Agents */}
        <div className="w-72 flex-shrink-0 border-r border-gray-800 flex flex-col overflow-hidden bg-gray-950">
          <div className="px-4 py-3 border-b border-gray-800">
            <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Agents</h2>
          </div>
          <div className="flex-1 overflow-y-auto p-3 space-y-2">
            {leftSidebar}
          </div>
        </div>

        {/* Center Panel - Main workspace */}
        <div className="flex-1 flex flex-col overflow-hidden min-w-0">
          {centerPanel}
        </div>

        {/* Right Panel - Terminal output */}
        <div className="w-96 flex-shrink-0 border-l border-gray-800 flex flex-col overflow-hidden bg-gray-950">
          <div className="px-4 py-3 border-b border-gray-800">
            <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Terminal</h2>
          </div>
          <div className="flex-1 overflow-hidden">
            {rightPanel}
          </div>
        </div>
      </div>
    </div>
  );
}
