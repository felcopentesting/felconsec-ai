interface Props {
  hermesConnected: boolean;
  ollamaConnected: boolean;
  opencodeConnected: boolean;
  currentPhase: string;
  lastAction: string;
  target: string;
  model: string;
}

export function AgentStatusBar({ hermesConnected, ollamaConnected, opencodeConnected, currentPhase, lastAction, target, model }: Props) {
  return (
    <div className="px-4 py-1.5 bg-gray-900 border-b border-gray-800 flex items-center justify-between">
      {/* Left: Agent Status */}
      <div className="flex items-center gap-4">
        <span className="text-xs font-semibold text-cyan-400 uppercase tracking-wider">Pentest Triad</span>
        <span className="text-gray-600">|</span>
        <span className="flex items-center gap-1.5">
          <span className={`w-2 h-2 rounded-full ${hermesConnected ? 'bg-emerald-400' : 'bg-rose-400'}`} />
          <span className="text-xs text-gray-400">Hermes</span>
          <span className={`w-2 h-2 rounded-full ${ollamaConnected ? 'bg-emerald-400' : 'bg-rose-400'}`} />
          <span className="text-xs text-gray-400">OpenRouter</span>
          <span className={`w-2 h-2 rounded-full ${opencodeConnected ? 'bg-emerald-400' : 'bg-rose-400'}`} />
          <span className="text-xs text-gray-400">OpenCode</span>
        </span>
        <span className="text-gray-600">|</span>
        <span className="text-xs text-gray-500">
          Phase: <span className="text-gray-300 font-medium">{currentPhase}</span>
        </span>
        <span className="text-xs text-gray-500">
          Action: <span className="text-gray-300">{lastAction}</span>
        </span>
      </div>

      {/* Right: Target & Model */}
      <div className="flex items-center gap-4">
        <span className="text-xs text-gray-500">
          Target: <span className="text-amber-400 font-mono">{target}</span>
        </span>
        <span className="text-xs text-gray-500">
          Model: <span className="text-gray-300">{model}</span>
        </span>
      </div>
    </div>
  );
}
