import { useState } from 'react';
import { useModels, CustomModels } from '../hooks/useModelSelection';

interface Props {
  open: boolean;
  onClose: () => void;
}

export function SettingsModal({ open, onClose }: Props) {
  const { customModels, setCustomModels } = useModels();
  const [form, setForm] = useState<CustomModels>({ ...customModels });
  const [saved, setSaved] = useState(false);

  const handleSave = () => {
    setCustomModels(form);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const handleChange = (field: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setForm(prev => ({ ...prev, [field]: e.target.value }));
  };

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm">
      <div className="w-full max-w-lg p-6 bg-gray-900 border border-gray-800 rounded-lg shadow-xl">
        <div className="flex justify-between items-start mb-6">
          <h2 className="text-xl font-bold text-gray-100">Model Settings</h2>
          <button
            onClick={onClose}
            className="p-1 text-gray-400 hover:text-gray-300 hover:bg-gray-800 rounded"
          >
            ×
          </button>
        </div>

        <p className="mb-6 text-gray-400 text-sm">
          Enter custom model IDs for each agent. Leave blank to use the default model for that agent.
          Format: provider/model-id (e.g., anthropic/claude-sonnet-4)
        </p>

        <div className="space-y-6">
          {/* Hermes Model */}
          <div>
            <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              Hermes Agent Model
            </label>
            <input
              type="text"
              value={form.hermes || ''}
              onChange={handleChange('hermes')}
              placeholder="e.g. hermes-3-llama-3.1-8b"
              className="w-full px-4 py-3 bg-gray-900 border border-gray-800 rounded-lg text-gray-100 placeholder-gray-600 focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/20 transition-all"
            />
          </div>

          {/* OpenCode Model */}
          <div>
            <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              OpenCode Agent Model
            </label>
            <input
              type="text"
              value={form.opencode || ''}
              onChange={handleChange('opencode')}
              placeholder="e.g. gpt-4o"
              className="w-full px-4 py-3 bg-gray-900 border border-gray-800 rounded-lg text-gray-100 placeholder-gray-600 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-all"
            />
          </div>

          {/* OpenRouter Model */}
          <div>
            <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              OpenRouter Agent Model
            </label>
            <input
              type="text"
              value={form.openrouter || ''}
              onChange={handleChange('openrouter')}
              placeholder="e.g. anthropic/claude-sonnet-4"
              className="w-full px-4 py-3 bg-gray-900 border border-gray-800 rounded-lg text-gray-100 placeholder-gray-600 focus:outline-none focus:border-amber-500/50 focus:ring-1 focus:ring-amber-500/20 transition-all"
            />
          </div>
        </div>

        <div className="flex items-center justify-between px-5 py-4 border-t border-gray-800">
          <div>
            {saved && (
              <span className="text-[11px] text-emerald-400 font-medium animate-pulse">
                &#10003; Saved & applied
              </span>
            )}
          </div>
          <div className="flex gap-2">
            <button
              onClick={onClose}
              className="px-4 py-2 rounded text-xs text-gray-400 hover:text-gray-200 hover:bg-gray-800 transition-colors"
            >
              Cancel
            </button>
            <button
              onClick={handleSave}
              className="px-5 py-2 rounded text-xs font-medium text-gray-950 bg-cyan-400 hover:bg-cyan-300 transition-colors"
            >
              Save
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}