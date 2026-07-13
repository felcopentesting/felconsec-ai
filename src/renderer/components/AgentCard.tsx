import { useState } from 'react';
import { useModels } from '../hooks/useModelSelection';

interface Props {
  type: 'hermes' | 'opencode' | 'openrouter';
  label: string;
  icon: string;
  connected: boolean;
  description: string;
}

export function AgentCard({ type, label, icon, connected, description }: Props) {
  const { models } = useModels();
  const modelMap: Record<'herpes' | 'opencode' | 'openrouter', string> = {
    hermes: models.hermes,
    opencode: models.opencode,
    openrouter: models.openrouter,
  };
  const currentModel = modelMap[type as keyof typeof modelMap] || '';

  return (
    <div className="flex flex-col items-start px-4 py-3 bg-gray-900 border border-gray-800 rounded-lg hover:border-gray-700 transition-borders cursor-default">
      <div className="flex items-center gap-3 w-full">
        <div className="flex-shrink-0">
          <div className={`flex h-8 w-8 items-center justify-center rounded-lg ${connected ? 'bg-cyan-500/20 text-cyan-400' : 'bg-gray-800/50 text-gray-500'}`}>
            {icon}
          </div>
        </div>
        <div className="flex-1 space-y-1">
          <div className="flex justify-between w-full">
            <h3 className="text-sm font-semibold text-gray-100">{label}</h3>
            <div className="flex items-center gap-1 text-xs">
              {connected ? (
                <span className="w-2 h-2 rounded-full bg-emerald-400" />
              ) : (
                <span className="w-2 h-2 rounded-full bg-rose-400" />
              )}
              <span className="text-gray-500">{connected ? 'Online' : 'Offline'}</span>
            </div>
          </div>
          <p className="text-xs text-gray-500">{description}</p>
          {currentModel && (
            <p className="text-[10px] text-gray-400 truncate w-full max-w-xs">
              Model: {currentModel}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}