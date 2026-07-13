import { app, BrowserWindow, ipcMain, IpcMainInvokeEvent } from 'electron';
import path from 'path';
import { 
  initDatabase, createSession, getSession, listSessions, updateSessionPhase,
  addFinding, getFindings, addCredential, getCredentials, addChatMessage, getChatHistory
} from './database';
import { openrouterClient } from './openrouter-client';
import { toolRunner } from './tool-runner';
import { AgentSupervisor } from './supervisor';
import { createPipeline, getPipeline, destroyPipeline } from './pipeline-engine';
import { Session, ScopeConfig, PentestPhase, ChatMessage, Finding, Credential } from '../shared/types';

let mainWindow: BrowserWindow | null = null;
let supervisor: AgentSupervisor | null = null;

const createWindow = (): void => {
  mainWindow = new BrowserWindow({
    width: 1600,
    height: 1000,
    minWidth: 1200,
    minHeight: 700,
    title: 'Pentest Triad',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      allowRunningInsecureContent: false,
      preload: path.join(__dirname, '../preload/index.js'),
    },
    titleBarStyle: 'hiddenInset',
    backgroundColor: '#0a0a0f',
  });

  if (process.env.ELECTRON_RENDERER_URL) {
    mainWindow.loadURL(process.env.ELECTRON_RENDERER_URL);
    mainWindow.webContents.openDevTools();
  } else {
    mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));
  }

  mainWindow.on('closed', () => {
    mainWindow = null;
    supervisor?.cleanup();
  });
};

app.whenReady().then(() => {
  initDatabase();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  supervisor?.cleanup();
  if (process.platform !== 'darwin') app.quit();
});

// ─── IPC Handlers ───

// Session Management
ipcMain.handle('session:create', async (_event: IpcMainInvokeEvent, { target, model }: { target: string; model: string }) => {
  const sessionId = crypto.randomUUID();
  const now = Date.now();

  const scope: ScopeConfig = {
    target,
    allowedTools: [
      'nmap', 'sqlmap', 'gobuster', 'ffuf', 'nikto', 'curl', 'dig', 'whois',
      'whatweb', 'wafw00f', 'dirb', 'enum4linux', 'sslscan', 'wpscan', 'testssl'
    ],
    requireApproval: true,
    offScopeRefusal: true,
  };

  const session: Session = {
    id: sessionId,
    target,
    model,
    status: 'active',
    currentPhase: 'pre-recon',
    createdAt: now,
    updatedAt: now,
    scope
  };

  createSession(session);

  if (mainWindow) {
    supervisor = new AgentSupervisor({
      ollamaModel: model,
      engagementTarget: target,
      workspaceDir: path.join(app.getPath('userData'), 'engagements', sessionId),
      requireApproval: true
    }, mainWindow);

    await supervisor.initialize();
  }

  return session;
});

ipcMain.handle('session:get', async (_event, id: string) => {
  return getSession(id);
});

ipcMain.handle('session:list', async () => {
  return listSessions();
});

ipcMain.handle('session:update-phase', async (_event, { id, phase }: { id: string; phase: PentestPhase }) => {
  updateSessionPhase(id, phase);
});

// Hermes
ipcMain.handle('hermes:chat', async (_event, { message, sessionId, model }: { message: string; sessionId: string; model?: string }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.hermesChat(message, sessionId, model);
});

ipcMain.handle('hermes:phase', async (_event, sessionId: string) => {
  const session = getSession(sessionId);
  return session?.currentPhase || 'pre-recon';
});

ipcMain.handle('hermes:state', async (_event, sessionId: string) => {
  const orAvailable = await openrouterClient.isAvailable();
  return {
    hermesConnected: supervisor !== null,
    ollamaConnected: orAvailable,
    currentPhase: getSession(sessionId)?.currentPhase || 'pre-recon',
    lastAction: 'initialized',
    pendingApprovals: []
  };
});

// Tool Runner (Hermes Direct)
ipcMain.handle('tool:run', async (_event, { tool, args, sessionId }: { tool: string; args: string[]; sessionId: string }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.runTool(tool, args, sessionId);
});

// OpenRouter
ipcMain.handle('ollama:list', async () => {
  try {
    return await openrouterClient.listModels();
  } catch {
    return [];
  }
});

// ═══════════════════════════════════════════════════════════
// PENKIMI ENGINE IPC HANDLERS
// ═══════════════════════════════════════════════════════════

ipcMain.handle('engine:health', async () => {
  if (!supervisor) return { status: 'supervisor_uninitialized' };
  return supervisor.penkimiHealth();
});

ipcMain.handle('engine:scan', async (_event, { target, sessionId, enableExploitation }:
  { target: string; sessionId: string; enableExploitation?: boolean }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.penkimiScan(target, sessionId, enableExploitation);
});

ipcMain.handle('engine:step', async (_event, { target, step, sessionId }:
  { target: string; step: string; sessionId: string }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.penkimiStep(target, step, sessionId);
});

ipcMain.handle('engine:chat', async (_event, { messages, systemPrompt }:
  { messages: { role: string; content: string }[]; systemPrompt?: string }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.penkimiChat(messages, systemPrompt);
});

ipcMain.handle('engine:tool-run', async (_event, { tool, args, target, sessionId }:
  { tool: string; args: string[]; target: string; sessionId: string }) => {
  if (!supervisor) throw new Error('Supervisor not initialized');
  return supervisor.penkimiRunTool(tool, args, target, sessionId);
});

ipcMain.handle('engine:list-models', async () => {
  if (!supervisor) return [];
  return supervisor.penkimiListModels();
});

ipcMain.handle('engine:findings', async (_event, sessionId: string) => {
  if (!supervisor) return [];
  return supervisor.penkimiGetFindings(sessionId);
});

ipcMain.handle('ollama:chat', async (_event, { model, messages }: { model: string; messages: ChatMessage[] }) => {
  return openrouterClient.chat(model, messages);
});

// Database
ipcMain.handle('db:findings', async (_event, sessionId: string) => {
  return getFindings(sessionId);
});

ipcMain.handle('db:add-finding', async (_event, finding: Omit<Finding, 'id' | 'createdAt'>) => {
  return addFinding(finding);
});

ipcMain.handle('db:credentials', async (_event, sessionId: string) => {
  return getCredentials(sessionId);
});

ipcMain.handle('db:add-credential', async (_event, cred: Omit<Credential, 'id' | 'createdAt'>) => {
  return addCredential(cred);
});

// Approvals
ipcMain.handle('approval:approve', async (_event, { toolCallId, sessionId }: { toolCallId: string; sessionId: string }) => {
  return { approved: true };
});

ipcMain.handle('approval:reject', async (_event, { toolCallId, sessionId }: { toolCallId: string; sessionId: string }) => {
  return { approved: false };
});

// ═══════════════════════════════════════════════════════════
// PIPELINE IPC HANDLERS (AutoRecon)
// ═══════════════════════════════════════════════════════════

ipcMain.handle('pipeline:start', async (_event, { sessionId, model }: { sessionId: string; model?: string }) => {
  if (!mainWindow) throw new Error('Main window not available');

  let pipeline = getPipeline(sessionId);
  if (!pipeline) {
    pipeline = createPipeline(sessionId, mainWindow, model);
  }

  // Start pipeline in background (don't block IPC)
  pipeline.start().catch(err => {
    console.error('Pipeline error:', err);
  });

  return { started: true };
});

ipcMain.handle('pipeline:stop', async (_event, sessionId: string) => {
  const pipeline = getPipeline(sessionId);
  if (pipeline) {
    pipeline.stop();
  }
  return { stopped: true };
});

ipcMain.handle('pipeline:skip', async (_event, { sessionId, stepId }: { sessionId: string; stepId: string }) => {
  const pipeline = getPipeline(sessionId);
  if (pipeline) {
    pipeline.skipStep(stepId);
  }
  return { skipped: stepId };
});

ipcMain.handle('pipeline:state', async (_event, sessionId: string) => {
  const pipeline = getPipeline(sessionId);
  return pipeline?.getState() || {
    phase: 'idle',
    currentStep: 0,
    totalSteps: 0,
    steps: [],
    completedSteps: [],
    skippedSteps: [],
    allFindings: [],
    allAssets: [],
    taskList: [],
    progress: 0,
    statusMessage: 'No pipeline active',
    isRunning: false
  };
});

ipcMain.handle('pipeline:execute-task', async (_event, { sessionId, taskId }: { sessionId: string; taskId: string }) => {
  const pipeline = getPipeline(sessionId);
  if (!pipeline) throw new Error('Pipeline not found');

  const state = pipeline.getState();
  const task = state.taskList.find(t => t.id === taskId);
  if (!task) throw new Error('Task not found');

  // Execute the task via tool runner
  if (!supervisor) throw new Error('Supervisor not initialized');

  const result = await supervisor.runTool(task.tool, task.args, sessionId);

  return { task, result };
});
