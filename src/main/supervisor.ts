import { spawn, ChildProcess, execSync } from 'child_process';
import path from 'path';
import { app, BrowserWindow } from 'electron';
import { 
  Session, PentestPhase, ScopeConfig, ChatMessage, AgentState, ToolCall, ToolResult 
} from '../shared/types';
import { openrouterClient } from './openrouter-client';
import { toolRunner } from './tool-runner';
import { 
  createSession, getSession, updateSessionPhase, addChatMessage, getChatHistory 
} from './database';

const PENKIMI_ENGINE_PORT = 8643;
const PENKIMI_ENGINE_URL = `http://127.0.0.1:${PENKIMI_ENGINE_PORT}`;

interface SupervisorConfig {
  ollamaModel: string;
  engagementTarget: string;
  workspaceDir: string;
  requireApproval: boolean;
}

export class AgentSupervisor {
  private hermes: ChildProcess | null = null;
  private config: SupervisorConfig;
  private mainWindow: BrowserWindow | null = null;
  private state: AgentState = {
    hermesConnected: false,
    ollamaConnected: false,
    opencodeConnected: false,
    currentPhase: 'pre-recon',
    lastAction: 'initialized',
    pendingApprovals: []
  };

  constructor(config: SupervisorConfig, mainWindow: BrowserWindow) {
    this.config = config;
    this.mainWindow = mainWindow;
    // Removed scope validation for pentest engagement - user assumes responsibility
  }

  async initialize(): Promise<void> {
    // Check OpenRouter
    this.state.ollamaConnected = openrouterClient.isAvailable();
    // Check OpenCode binary
    try {
      const { execSync } = require('child_process');
      execSync('which opencode', { stdio: 'ignore' });
      this.state.opencodeConnected = true;
    } catch {
      this.state.opencodeConnected = false;
    }
    this.broadcastState();

    if (!this.state.ollamaConnected) {
      console.warn('[Supervisor] OpenRouter API key not configured (set OPENROUTER_API_KEY)');
    }

    // Start PenKimi engine (Python FastAPI backend)
    await this.startPenkimiEngine();

    // Start Hermes agent (if installed locally)
    await this.startHermes();
  }

  async startHermes(): Promise<void> {
    try {
      this.hermes = spawn('hermes', ['gateway', '--skill', 'official/security/web-pentest'], {
        env: {
          ...process.env,
          HERMES_API_SERVER_ENABLED: 'true',
          HERMES_API_SERVER_PORT: '8642',
          HERMES_APPROVALS_MODE: this.config.requireApproval ? 'manual' : 'auto',
          HERMES_SCOPE_TARGET: this.config.engagementTarget,
          HERMES_OLLAMA_MODEL: this.config.ollamaModel,
          HERMES_OLLAMA_HOST: 'http://127.0.0.1:11434',
          HERMES_WORKSPACE_DIR: this.config.workspaceDir,
        },
      });

      this.hermes.stdout?.on('data', (d) => {
        console.log('[Hermes]', d.toString());
      });

      this.hermes.stderr?.on('data', (d) => {
        console.error('[Hermes]', d.toString());
      });

      this.hermes.on('close', (code) => {
        console.log(`[Hermes] Agent exited with code ${code}`);
        this.state.hermesConnected = false;
        this.broadcastState();
      });

      await new Promise(r => setTimeout(r, 2000));
      this.state.hermesConnected = true;
      this.broadcastState();

    } catch (err) {
      console.warn('[Supervisor] Hermes not found, using Ollama fallback for methodology');
      this.state.hermesConnected = false;
      this.broadcastState();
    }
  }

  async hermesChat(message: string, sessionId: string, model?: string): Promise<ChatMessage> {
    const session = getSession(sessionId);
    if (!session) throw new Error('Session not found');

    // Save user message
    addChatMessage(sessionId, 'user', message);

    let response: string;

    if (this.state.hermesConnected) {
      // Use Hermes for methodology-driven responses
      try {
        const hermesResponse = await this.callHermesAPI('/chat', {
          message,
          sessionId,
          target: session.target,
          phase: session.currentPhase
        });
        response = hermesResponse.content;

        // Update phase if Hermes advanced it
        if (hermesResponse.phase && hermesResponse.phase !== session.currentPhase) {
          updateSessionPhase(sessionId, hermesResponse.phase);
          this.state.currentPhase = hermesResponse.phase;
        }

      } catch (err) {
        console.warn('[Hermes] API call failed, falling back to (OpenRouter)');
        response = await this.fallbackOllamaChat(message, session, model);
      }
    } else {
      // Fallback: Use OpenRouter with pentest system prompt
      response = await this.fallbackOllamaChat(message, session, model);
    }

    // Save assistant response
    addChatMessage(sessionId, 'assistant', response);

    this.state.lastAction = `hermes_chat: ${message.slice(0, 50)}...`;
    this.broadcastState();

    return {
      role: 'assistant',
      content: response,
      timestamp: Date.now()
    };
  }

  async runTool(tool: string, args: string[], sessionId: string): Promise<ToolResult> {
    const session = getSession(sessionId);
    if (!session) throw new Error('Session not found');

    const toolCall: ToolCall = {
      tool,
      args,
      target: session.target,
      sessionId,
      requiresApproval: session.scope.requireApproval,
      reason: `Phase: ${session.currentPhase}`
    };

    // If approval required, queue it
    if (session.scope.requireApproval) {
      this.state.pendingApprovals.push(toolCall);
      this.broadcastState();

      // For now, auto-approve in dev mode. In production, wait for user.
      // TODO: Implement approval dialog
    }

    const result = await toolRunner.runTool(toolCall, (data) => {
      this.mainWindow?.webContents.send('tool-output', data);
    });

    this.mainWindow?.webContents.send('tool-complete', result.exitCode);
    this.state.lastAction = `tool: ${tool} ${args.join(' ')}`;
    this.broadcastState();

    return result;
  }

  private async fallbackOllamaChat(message: string, session: Session, modelOverride?: string): Promise<string> {
    const history = getChatHistory(session.id);
    const effectiveModel = modelOverride || session.model;

    const systemPrompt = `You are Hermes, a senior penetration testing lead. You follow a strict phased methodology:

**Current Engagement:**
- Target: ${session.target}
- Phase: ${session.currentPhase}
- Model: ${effectiveModel}

**Methodology (Hermes-style):**
1. Pre-Recon: Source analysis, passive reconnaissance (offline)
2. Recon: Active scanning, service discovery, port enumeration
3. Vulnerability Analysis: Exhaust bypass attempts before dismissing findings. No false positives without proof.
4. Exploitation: Proof-based only. No theoretical exploits. Evidence required.
5. Reporting: "No Exploit, No Report" - every finding must have reproducible evidence.

**Scope Rules:**
- Target: ${session.scope.target} ONLY
- Off-scope hosts must be refused
- All findings must include: severity, evidence, reproduction steps

Analyze the user's request and provide the next step in the methodology. If a tool is needed, specify which tool and why. Be concise but thorough.`;

    return openrouterClient.chat(effectiveModel, history as ChatMessage[], systemPrompt);
  }

  private async callHermesAPI(endpoint: string, payload: any): Promise<any> {
    const response = await fetch(`http://127.0.0.1:8642${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (!response.ok) throw new Error(`Hermes API error: ${response.status}`);
    return response.json();
  }

  // ═══════════════════════════════════════════════════════════
  // PENKIMI ENGINE BRIDGE (Python FastAPI backend)
  // ═══════════════════════════════════════════════════════════

  private penkimiProcess: ChildProcess | null = null;
  private penkimiAvailable: boolean = false;

  async startPenkimiEngine(): Promise<void> {
    const engineDir = app.isPackaged
      ? path.join(process.resourcesPath, 'engine')
      : path.resolve(app.getAppPath(), 'engine');

    try {
      // Check if engine is already running
      const healthCheck = await fetch(`${PENKIMI_ENGINE_URL}/health`, { signal: AbortSignal.timeout(2000) });
      if (healthCheck.ok) {
        console.log('[PenKimi] Engine already running');
        this.penkimiAvailable = true;
        this.broadcastState();
        return;
      }
    } catch {
      // Not running, will start it
    }

    try {
      // Try uvirt (installed) first, fallback to python3
      let pythonCmd = 'python3';
      try {
        execSync('which uvicorn', { stdio: 'ignore' });
        pythonCmd = 'uvicorn';
      } catch {
        // use python3
      }

      const env = {
        ...process.env,
        PENKIMI_HOST: '127.0.0.1',
        PENKIMI_PORT: String(PENKIMI_ENGINE_PORT),
        PENKIMI_DB: path.join(app.getPath('userData'), 'penkimi.db'),
      };

      if (pythonCmd === 'uvicorn') {
        this.penkimiProcess = spawn('uvicorn', [
          'engine.main:app',
          '--host', '127.0.0.1',
          '--port', String(PENKIMI_ENGINE_PORT),
          '--log-level', 'info',
        ], {
          cwd: engineDir,
          env,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } else {
        this.penkimiProcess = spawn('python3', [
          '-m', 'uvicorn', 'engine.main:app',
          '--host', '127.0.0.1',
          '--port', String(PENKIMI_ENGINE_PORT),
          '--log-level', 'info',
        ], {
          cwd: engineDir,
          env,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      }

      this.penkimiProcess.stdout?.on('data', (d) => {
        console.log('[PenKimi]', d.toString().trim());
      });

      this.penkimiProcess.stderr?.on('data', (d) => {
        console.error('[PenKimi]', d.toString().trim());
      });

      this.penkimiProcess.on('close', (code) => {
        console.log(`[PenKimi] Engine exited with code ${code}`);
        this.penkimiAvailable = false;
        this.penkimiProcess = null;
        this.broadcastState();
      });

      // Wait for engine to be ready
      for (let i = 0; i < 15; i++) {
        await new Promise(r => setTimeout(r, 1000));
        try {
          const res = await fetch(`${PENKIMI_ENGINE_URL}/health`, { signal: AbortSignal.timeout(2000) });
          if (res.ok) {
            const data = await res.json();
            this.penkimiAvailable = true;
            this.state.lastAction = `penkimi_ready: ${data.provider || 'no-llm'}`;
            this.broadcastState();
            console.log(`[PenKimi] Engine ready (${data.provider})`);
            return;
          }
        } catch {
          continue;
        }
      }
      console.warn('[PenKimi] Engine failed to start within 15s');
    } catch (err) {
      console.warn('[PenKimi] Failed to start engine:', err);
      this.penkimiAvailable = false;
    }
  }

  async penkimiHealth(): Promise<any> {
    if (!this.penkimiAvailable) return { status: 'unavailable' };
    try {
      const res = await fetch(`${PENKIMI_ENGINE_URL}/health`, { signal: AbortSignal.timeout(3000) });
      return res.ok ? res.json() : { status: 'error', code: res.status };
    } catch {
      return { status: 'unreachable' };
    }
  }

  async penkimiScan(target: string, sessionId: string, enableExploitation: boolean = false): Promise<any> {
    return this.callPenkimiAPI('/scan', {
      target,
      session_id: sessionId,
      enable_exploitation: enableExploitation,
      workflow: 'autorecon',
    });
  }

  async penkimiStep(target: string, step: string, sessionId: string): Promise<any> {
    return this.callPenkimiAPI('/scan/step', {
      target,
      step,
      session_id: sessionId,
    });
  }

  async penkimiChat(messages: { role: string; content: string }[], systemPrompt?: string): Promise<any> {
    return this.callPenkimiAPI('/chat', {
      messages,
      system_prompt: systemPrompt || '',
      temperature: 0.3,
    });
  }

  async penkimiRunTool(tool: string, args: string[], target: string, sessionId: string): Promise<any> {
    return this.callPenkimiAPI('/tool/run', {
      tool,
      args,
      target,
      session_id: sessionId,
    });
  }

  async penkimiListModels(): Promise<string[]> {
    try {
      const res = await fetch(`${PENKIMI_ENGINE_URL}/models`, { signal: AbortSignal.timeout(3000) });
      if (res.ok) {
        const data = await res.json();
        return data.models || [];
      }
    } catch {
      // fallthrough
    }
    return [];
  }

  async penkimiGetFindings(sessionId: string): Promise<any[]> {
    try {
      const res = await fetch(`${PENKIMI_ENGINE_URL}/findings/${sessionId}`, { signal: AbortSignal.timeout(3000) });
      if (res.ok) {
        const data = await res.json();
        return data.findings || [];
      }
    } catch {
      // fallthrough
    }
    return [];
  }

  private async callPenkimiAPI(endpoint: string, payload: any): Promise<any> {
    if (!this.penkimiAvailable) throw new Error('PenKimi engine not available');
    const response = await fetch(`${PENKIMI_ENGINE_URL}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(600000), // 10min timeout for scans
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(`PenKimi API error ${response.status}: ${text}`);
    }
    return response.json();
  }

  private broadcastState(): void {
    this.mainWindow?.webContents.send('agent-state-change', this.state);
  }

  private validateScope(target: string): boolean {
    const forbidden = ['127.0.0.1', 'localhost', '0.0.0.0', '::1', '192.168.0.1', '192.168.1.1'];
    return !forbidden.includes(target);
  }

  cleanup(): void {
    this.hermes?.kill();
    if (this.penkimiProcess) {
      this.penkimiProcess.kill('SIGTERM');
      this.penkimiProcess = null;
    }
    toolRunner.stopTool(this.config.engagementTarget);
  }
}

const ALLOWED_TOOLS = [
  'nmap', 'sqlmap', 'gobuster', 'ffuf', 'nikto', 'curl', 'dig', 'whois',
  'whatweb', 'wafw00f', 'dirb', 'dirsearch', 'sublist3r', 'amass',
  'enum4linux', 'ldapsearch', 'rpcclient', 'smbclient', 'snmpwalk',
  'sslscan', 'testssl', 'wpscan', 'joomscan', 'droopescan', 'cmsmap'
];
