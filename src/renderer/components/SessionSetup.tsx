import { useState } from 'react';
import { useModels } from '../hooks/useModelSelection';

interface Props {
  onStart: (target: string, model: string) => void;
}

export function SessionSetup({ onStart }: Props) {
  const { models } = useModels();
  const [target, setTarget] = useState('');
  const [agent, setAgent] = useState<'hermes' | 'opencode' | 'openrouter'>('hermes');
  const [isStarting, setIsStarting] = useState(false);

  const handleStart = async () => {
    if (!target.trim()) return;
    setIsStarting(true);
    const modelToUse = models[agent];
    onStart(target.trim(), modelToUse);
  };

  return (
    <div className="h-screen flex items-center justify-center bg-gray-950">
      <div className="w-full max-w-2xl p-8">
        <div className="text-center mb-10">
          <h1 className="text-4xl font-bold text-cyan-400 mb-2 tracking-tight">Pentest Triad</h1>
          <p className="text-gray-400 text-sm">AI-Powered Penetration Testing Workbench</p>
          <div className="flex items-center justify-center gap-4 mt-4 text-xs text-gray-500">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              {agent === 'hermes' ? 'Hermes Agent' : agent === 'opencode' ? 'OpenCode' : 'OpenRouter'}
              <span className="text-gray-400 ml-2">({models[agent]})</span>
            </span>
          </div>
        </div>

        <div className="space-y-6">
          {/* Target Input */}
          <div>
            <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              Engagement Target
            </label>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="192.168.1.100 or target.com"
              className="w-full px-4 py-3 bg-gray-900 border border-gray-800 rounded-lg text-gray-100 placeholder-gray-600 focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/20 transition-all"
            />
            <p className="mt-1.5 text-xs text-gray-500">
              This target will be strictly enforced. Off-scope hosts will be refused.
            </p>
          </div>

          {/* Agent Selection */}
          <div>
            <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              Agent Selection
            </label>
            <div className="flex space-x-3">
              <button
                onClick={() => setAgent('hermes')}
                className={`flex-1 px-4 py-3 rounded-lg transition-all ${agent === 'hermes' ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500' : 'bg-gray-900 text-gray-300 border border-gray-800 hover:bg-gray-800'}`}
              >
                Hermes Agent
              </button>
              <button
                onClick={() => setAgent('opencode')}
                className={`flex-1 px-4 py-3 rounded-lg transition-all ${agent === 'opencode' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500' : 'bg-gray-900 text-gray-300 border border-gray-800 hover:bg-gray-800'}`}
              >
                OpenCode
              </button>
              <button
                onClick={() => setAgent('openrouter')}
                className={`flex-1 px-4 py-3 rounded-lg transition-all ${agent === 'openrouter' ? 'bg-amber-500/20 text-amber-400 border border-amber-500' : 'bg-gray-900 text-gray-300 border border-gray-800 hover:bg-gray-800'}`}
              >
                OpenRouter
              </button>
            </div>
          </div>

          {/* Model Source Notice */}
          <div>
            <p className="text-xs text-gray-500">
              Model for <strong className="text-cyan-400">{agent === 'hermes' ? 'Hermes' : agent === 'opencode' ? 'OpenCode' : 'OpenRouter'}</strong>
              is taken from Settings → Model Settings. Current: <code className="bg-gray-900 px-1 rounded">{models[agent]}</code>
            </p>
          </div>

          {/* Authorization Warning */}
          <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
            <div className="flex items-start gap-3">
              <span className="text-amber-400 text-lg">⚠</span>
              <div className="text-xs text-gray-400 leading-relaxed">
                <strong className="text-amber-400">Authorization Required:</strong> You must have explicit permission to test the target. This tool is for authorized security testing only.
                <br />
                <strong className="text-amber-400">Methodology:</strong> Follows WAHH pentest standard with "No Exploit, No Report" principle.
              </div>
            </div>
          </div>

          {/* Start Button */}
          <button
            onClick={handleStart}
            disabled={!target.trim() || isStarting}
            className="w-full py-3 bg-cyan-500 hover:bg-cyan-400 disabled:bg-gray-800 disabled:text-gray-600 text-gray-950 font-bold rounded-lg transition-all disabled:cursor-not-allowed"
          >
            {isStarting ? 'Initializing...' : 'Start Engagement'}
          </button>
        </div>
      </div>
    </div>
  );
}