import { createContext, useContext, useState, ReactNode, Dispatch, SetStateAction, useEffect } from 'react';

export interface AgentModels {
  hermes: string;
  opencode: string;
  openrouter: string;
}

export interface CustomModels {
  hermes: string;
  opencode: string;
  openrouter: string;
}

export type AgentType = 'hermes' | 'opencode' | 'openrouter';

interface ModelContextValue {
  models: AgentModels;
  setModels: Dispatch<SetStateAction<AgentModels>>;
  selectedAgent: AgentType;
  setSelectedAgent: Dispatch<SetStateAction<AgentType>>;
  customModels: CustomModels;
  setCustomModels: (m: CustomModels) => void;
}

// Defaults (used only when no custom model is set)
const defaultModels: AgentModels = {
  hermes: 'hermes-3-llama-3.1-8b',
  opencode: 'gpt-4o',
  openrouter: 'anthropic/claude-sonnet-4',
};

const defaultCustom: CustomModels = {
  hermes: '',
  opencode: '',
  openrouter: '',
};

const STORAGE_KEY = 'pentest-triad-custom-models';

function loadCustomModels(): CustomModels {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        hermes: typeof parsed.hermes === 'string' ? parsed.hermes : '',
        opencode: typeof parsed.opencode === 'string' ? parsed.opencode : '',
        openrouter: typeof parsed.openrouter === 'string' ? parsed.openrouter : '',
      };
    }
  } catch {
    // ignore corrupt data
  }
  return { ...defaultCustom };
}

const ModelCtx = createContext<ModelContextValue>({
  models: defaultModels,
  setModels: () => {},
  selectedAgent: 'hermes',
  setSelectedAgent: () => {},
  customModels: defaultCustom,
  setCustomModels: () => {},
});

export function ModelProvider({ children }: { children: ReactNode }) {
  const [customModels, setCustomModelsState] = useState<CustomModels>(loadCustomModels);
  const [models, setModels] = useState<AgentModels>(() => {
    // Seed initial selected models from custom if set
    const c = loadCustomModels();
    return {
      hermes: c.hermes || defaultModels.hermes,
      opencode: c.opencode || defaultModels.opencode,
      openrouter: c.openrouter || defaultModels.openrouter,
    };
  });
  const [selectedAgent, setSelectedAgent] = useState<AgentType>('hermes');

  const setCustomModels = (m: CustomModels) => {
    setCustomModelsState(m);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(m));
    // Auto-select custom model if user saved one for the active agent
    setModels(prev => ({
      hermes: m.hermes || prev.hermes,
      opencode: m.opencode || prev.opencode,
      openrouter: m.openrouter || prev.openrouter,
    }));
  };

  return (
    <ModelCtx.Provider value={{ models, setModels, selectedAgent, setSelectedAgent, customModels, setCustomModels }}>
      {children}
    </ModelCtx.Provider>
  );
}

export function useModels() {
  return useContext(ModelCtx);
}