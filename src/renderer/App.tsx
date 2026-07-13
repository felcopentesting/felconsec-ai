import { useState, useEffect, useCallback } from 'react';
import { Session, AgentState } from '../shared/types';
import { SessionSetup } from './components/SessionSetup';
import { AgentStatusBar } from './components/AgentStatusBar';
import { TerminalPanel } from './components/TerminalPanel';
import { ChatPanel } from './components/ChatPanel';
import { AutoReconPipeline } from './components/AutoReconPipeline';
import { AgentCard } from './components/AgentCard';
import { DashboardLayout } from './components/DashboardLayout';
import { SettingsModal } from './components/SettingsModal';
import { ModelProvider, useModels, AgentType } from './hooks/useModelSelection';

function DashboardInner() {
  const { selectedAgent, models } = useModels();
  const [session, setSession] = useState<Session | null>(null);
  const [activeTab, setActiveTab] = useState<'chat' | 'pipeline'>('pipeline');
  const [agentState, setAgentState] = useState<AgentState>({
    hermesConnected: false,
    ollamaConnected: false,
    opencodeConnected: false,
    currentPhase: 'pre-recon',
    lastAction: 'ready',
    pendingApprovals: []
  });
  const [terminalOutput, setTerminalOutput] = useState('');
  const [isRunning, setIsRunning] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  useEffect(() => {
    const unsubAgent = window.pentestTriad.onAgentStateChange((state: AgentState) => {
      setAgentState(state);
    });
    return () => { unsubAgent(); };
  }, []);

  useEffect(() => {
    const unsubTool = window.pentestTriad.onToolOutput((data: string) => {
      setTerminalOutput(prev => prev + data);
    });
    const unsubComplete = window.pentestTriad.onToolComplete(() => {
      setIsRunning(false);
    });
    return () => { unsubTool(); unsubComplete(); };
  }, []);

  const handleStart = useCallback(async (target: string, model: string) => {
    const sess = await window.pentestTriad.createSession(target, model);
    setSession(sess);
  }, []);

  const sendChat = async (message: string): Promise<string> => {
    if (!session) return 'No active session';
    const activeModel = models[selectedAgent];
    const response = await window.pentestTriad.hermesChat(message, session.id, activeModel);
    return response.content;
  };

  if (!session) {
    return <SessionSetup onStart={handleStart} />;
  }

  return (
    <>
      <DashboardLayout
        header={
          <AgentStatusBar
            hermesConnected={agentState.hermesConnected}
            ollamaConnected={agentState.ollamaConnected}
            opencodeConnected={agentState.opencodeConnected}
            currentPhase={agentState.currentPhase}
            lastAction={agentState.lastAction}
            target={session.target}
            model={session.model}
          />
        }
        activeAgent={selectedAgent}
        onOpenSettings={() => setSettingsOpen(true)}
        leftSidebar={
        <>
          <AgentCard
            type="hermes"
            label="Hermes Agent"
            icon="🧠"
            connected={agentState.hermesConnected}
            description="Methodology lead & tool orchestration"
          />
          <AgentCard
            type="opencode"
            label="OpenCode"
            icon="⚡"
            connected={agentState.opencodeConnected}
            description="Automated code & exploit generation"
          />
          <AgentCard
            type="openrouter"
            label="OpenRouter"
            icon="🌐"
            connected={agentState.ollamaConnected}
            description="Unified LLM API proxy"
          />
        </>
      }
      centerPanel={
        <div className="flex flex-col h-full">
          {/* Tab Bar */}
          <div className="flex border-b border-gray-800 bg-gray-950">
            <button
              onClick={() => setActiveTab('pipeline')}
              className={`px-6 py-2.5 text-xs font-medium transition-colors ${
                activeTab === 'pipeline'
                  ? 'text-cyan-400 border-b-2 border-cyan-400'
                  : 'text-gray-500 hover:text-gray-300'
              }`}
            >
              AutoRecon Pipeline
            </button>
            <button
              onClick={() => setActiveTab('chat')}
              className={`px-6 py-2.5 text-xs font-medium transition-colors ${
                activeTab === 'chat'
                  ? 'text-cyan-400 border-b-2 border-cyan-400'
                  : 'text-gray-500 hover:text-gray-300'
              }`}
            >
              AI Chat
            </button>
          </div>

          {/* Main content */}
          <div className="flex-1 overflow-hidden">
            {activeTab === 'pipeline' ? (
              <AutoReconPipeline
                sessionId={session.id}
                onTaskExecute={(taskId: string) => {}}
                onStartPentest={() => {}}
              />
            ) : (
              <ChatPanel onSend={sendChat} agentName="Hermes" />
            )}
          </div>
        </div>
      }
      rightPanel={
        <TerminalPanel output={terminalOutput} isRunning={isRunning} />
      }
    />
    <SettingsModal open={settingsOpen} onClose={() => setSettingsOpen(false)} />
  </>);
}

export default function App() {
  return (
    <ModelProvider>
      <DashboardInner />
    </ModelProvider>
  );
}
