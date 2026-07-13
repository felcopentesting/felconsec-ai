import { contextBridge, ipcRenderer, IpcRendererEvent } from 'electron';
import { PentestAPI } from '../shared/types';

const api: PentestAPI = {
  // Session
  createSession: (target: string, model: string) => 
    ipcRenderer.invoke('session:create', { target, model }),

  getSession: (id: string) => 
    ipcRenderer.invoke('session:get', id),

  listSessions: () => 
    ipcRenderer.invoke('session:list'),

  updateSessionPhase: (id: string, phase: any) => 
    ipcRenderer.invoke('session:update-phase', { id, phase }),

  // Hermes
  hermesChat: (message: string, sessionId: string, model?: string) => 
    ipcRenderer.invoke('hermes:chat', { message, sessionId, model }),

  hermesGetPhase: (sessionId: string) => 
    ipcRenderer.invoke('hermes:phase', sessionId),

  hermesGetState: (sessionId: string) => 
    ipcRenderer.invoke('hermes:state', sessionId),

  // Tool Runner (Hermes Direct)
  runTool: (tool: string, args: string[], sessionId: string) => 
    ipcRenderer.invoke('tool:run', { tool, args, sessionId }),

  // OpenRouter
  ollamaListModels: () => 
    ipcRenderer.invoke('ollama:list'),

  ollamaChat: (model: string, messages: any[]) => 
    ipcRenderer.invoke('ollama:chat', { model, messages }),

  // Database
  getFindings: (sessionId: string) => 
    ipcRenderer.invoke('db:findings', sessionId),

  addFinding: (finding: any) => 
    ipcRenderer.invoke('db:add-finding', finding),

  getCredentials: (sessionId: string) => 
    ipcRenderer.invoke('db:credentials', sessionId),

  addCredential: (cred: any) => 
    ipcRenderer.invoke('db:add-credential', cred),

  // Terminal streaming
  onToolOutput: (callback: (data: string) => void) => {
    const handler = (_event: IpcRendererEvent, data: string) => callback(data);
    ipcRenderer.on('tool-output', handler);
    return () => ipcRenderer.removeListener('tool-output', handler);
  },

  onToolComplete: (callback: (code: number) => void) => {
    const handler = (_event: IpcRendererEvent, code: number) => callback(code);
    ipcRenderer.on('tool-complete', handler);
    return () => ipcRenderer.removeListener('tool-complete', handler);
  },

  onAgentStateChange: (callback: (state: any) => void) => {
    const handler = (_event: IpcRendererEvent, state: any) => callback(state);
    ipcRenderer.on('agent-state-change', handler);
    return () => ipcRenderer.removeListener('agent-state-change', handler);
  },

  // Approvals
  approveTool: (toolCallId: string, sessionId: string) => 
    ipcRenderer.invoke('approval:approve', { toolCallId, sessionId }),

  rejectTool: (toolCallId: string, sessionId: string) => 
    ipcRenderer.invoke('approval:reject', { toolCallId, sessionId }),

  // ═══════════════════════════════════════════════════════════
  // PIPELINE APIs (AutoRecon)
  // ═══════════════════════════════════════════════════════════

  pipelineStart: (sessionId: string, model?: string) =>
    ipcRenderer.invoke('pipeline:start', { sessionId, model }),

  pipelineStop: (sessionId: string) =>
    ipcRenderer.invoke('pipeline:stop', sessionId),

  pipelineSkip: (sessionId: string, stepId: string) =>
    ipcRenderer.invoke('pipeline:skip', { sessionId, stepId }),

  pipelineState: (sessionId: string) =>
    ipcRenderer.invoke('pipeline:state', sessionId),

  pipelineExecuteTask: (sessionId: string, taskId: string) =>
    ipcRenderer.invoke('pipeline:execute-task', { sessionId, taskId }),

  onPipelineStateChange: (callback: (state: any) => void) => {
    const handler = (_event: IpcRendererEvent, state: any) => callback(state);
    ipcRenderer.on('pipeline-state-change', handler);
    return () => ipcRenderer.removeListener('pipeline-state-change', handler);
  },

  onPipelineToolOutput: (callback: (data: { stepId: string; data: string }) => void) => {
    const handler = (_event: IpcRendererEvent, data: { stepId: string; data: string }) => callback(data);
    ipcRenderer.on('pipeline-tool-output', handler);
    return () => ipcRenderer.removeListener('pipeline-tool-output', handler);
  },

  // ═══════════════════════════════════════════════════════════
  // PENKIMI ENGINE APIs (Python FastAPI backend)
  // ═══════════════════════════════════════════════════════════

  engineHealth: () =>
    ipcRenderer.invoke('engine:health'),

  engineScan: (target: string, sessionId?: string, enableExploitation?: boolean) =>
    ipcRenderer.invoke('engine:scan', { target, sessionId, enableExploitation }),

  engineStep: (target: string, step: string, sessionId: string) =>
    ipcRenderer.invoke('engine:step', { target, step, sessionId }),

  engineChat: (messages: { role: string; content: string }[], systemPrompt?: string) =>
    ipcRenderer.invoke('engine:chat', { messages, systemPrompt }),

  engineRunTool: (tool: string, args: string[], target: string, sessionId: string) =>
    ipcRenderer.invoke('engine:tool-run', { tool, args, target, sessionId }),

  engineListModels: () =>
    ipcRenderer.invoke('engine:list-models'),

  engineGetFindings: (sessionId: string) =>
    ipcRenderer.invoke('engine:findings', sessionId),
};

contextBridge.exposeInMainWorld('pentestTriad', api);
