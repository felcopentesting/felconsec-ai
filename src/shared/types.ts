export interface Session {
  id: string;
  target: string;
  model: string;
  status: 'active' | 'paused' | 'completed' | 'error';
  currentPhase: PentestPhase;
  createdAt: number;
  updatedAt: number;
  scope: ScopeConfig;
}

export type PentestPhase = 
  | 'pre-recon' 
  | 'recon' 
  | 'vuln-analysis' 
  | 'exploitation' 
  | 'reporting' 
  | 'completed';

export interface ScopeConfig {
  target: string;
  allowedTools: string[];
  requireApproval: boolean;
  offScopeRefusal: boolean;
  maxDepth?: number;
}

export interface Finding {
  id: string;
  sessionId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  evidence: string;
  tool: string;
  cwe?: string;
  cvss?: number;
  createdAt: number;
  phase: PentestPhase;
}

export interface Credential {
  id: string;
  sessionId: string;
  service: string;
  username?: string;
  password?: string;
  hash?: string;
  source: string;
  createdAt: number;
}

export interface ToolCall {
  tool: string;
  args: string[];
  target: string;
  sessionId: string;
  requiresApproval: boolean;
  reason: string;
}

export interface ToolResult {
  output: string;
  exitCode: number;
  duration: number;
  finding?: Partial<Finding>;
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  timestamp: number;
  metadata?: Record<string, any>;
}

export interface OllamaModel {
  name: string;
  model: string;
  size: number;
  parameter_size?: string;
  quantization_level?: string;
}

export interface AgentState {
  hermesConnected: boolean;
  ollamaConnected: boolean;
  opencodeConnected: boolean;
  currentPhase: string;
  lastAction: string;
  pendingApprovals: any[];
}

// ═══════════════════════════════════════════════════════════
// PIPELINE TYPES (AutoRecon)
// ═══════════════════════════════════════════════════════════

export type PipelinePhase = 
  | 'idle'
  | 'asset_analysis'
  | 'interface_acquisition' 
  | 'risk_screening'
  | 'ai_analysis'
  | 'task_generation'
  | 'completed'
  | 'error';

export interface PipelineStep {
  id: string;
  name: string;
  tool: string;
  args: string[];
  phase: PipelinePhase;
  description: string;
  estimatedTime: number;
  skippable: boolean;
}

export interface GeneratedTask {
  id: string;
  priority: number;
  name: string;
  tool: string;
  target: string;
  args: string[];
  rationale: string;
  expectedOutcome: string;
  phase: PentestPhase;
  dependencies: string[];
  smokingGun: boolean;
}

export interface PipelineState {
  phase: PipelinePhase;
  currentStep: number;
  totalSteps: number;
  steps: PipelineStep[];
  completedSteps: string[];
  skippedSteps: string[];
  allFindings: any[];
  allAssets: any[];
  taskList: GeneratedTask[];
  progress: number;
  statusMessage: string;
  isRunning: boolean;
  error?: string;
}

// ═══════════════════════════════════════════════════════════

export interface PentestAPI {
  // Session
  createSession: (target: string, model: string) => Promise<Session>;
  getSession: (id: string) => Promise<Session | null>;
  listSessions: () => Promise<Session[]>;
  updateSessionPhase: (id: string, phase: PentestPhase) => Promise<void>;

  // Hermes (Methodology Agent)
  hermesChat: (message: string, sessionId: string, model?: string) => Promise<ChatMessage>;
  hermesGetPhase: (sessionId: string) => Promise<PentestPhase>;
  hermesGetState: (sessionId: string) => Promise<AgentState>;

  // Tool Runner (Hermes Direct)
  runTool: (tool: string, args: string[], sessionId: string) => Promise<ToolResult>;

  // OpenRouter
  ollamaListModels: () => Promise<OllamaModel[]>;
  ollamaChat: (model: string, messages: ChatMessage[]) => Promise<string>;

  // Database
  getFindings: (sessionId: string) => Promise<Finding[]>;
  addFinding: (finding: Omit<Finding, 'id' | 'createdAt'>) => Promise<Finding>;
  getCredentials: (sessionId: string) => Promise<Credential[]>;
  addCredential: (cred: Omit<Credential, 'id' | 'createdAt'>) => Promise<Credential>;

  // Terminal streaming
  onToolOutput: (callback: (data: string) => void) => (() => void);
  onToolComplete: (callback: (code: number) => void) => (() => void);
  onAgentStateChange: (callback: (state: AgentState) => void) => (() => void);

  // Approvals
  approveTool: (toolCallId: string, sessionId: string) => Promise<{ approved: boolean }>;
  rejectTool: (toolCallId: string, sessionId: string) => Promise<{ approved: boolean }>;

  // ═══════════════════════════════════════════════════════════
  // PIPELINE APIs (AutoRecon)
  // ═══════════════════════════════════════════════════════════
  pipelineStart: (sessionId: string, model?: string) => Promise<{ started: boolean }>;
  pipelineStop: (sessionId: string) => Promise<{ stopped: boolean }>;
  pipelineSkip: (sessionId: string, stepId: string) => Promise<{ skipped: string }>;
  pipelineState: (sessionId: string) => Promise<PipelineState>;
  pipelineExecuteTask: (sessionId: string, taskId: string) => Promise<{ task: GeneratedTask; result: ToolResult }>;
  onPipelineStateChange: (callback: (state: PipelineState) => void) => (() => void);
  onPipelineToolOutput: (callback: (data: { stepId: string; data: string }) => void) => (() => void);

  // ═══════════════════════════════════════════════════════════
  // PENKIMI ENGINE APIs (Python FastAPI backend)
  // ═══════════════════════════════════════════════════════════
  engineHealth: () => Promise<{ status: string; provider?: string; provider_status?: string }>;
  engineScan: (target: string, sessionId?: string, enableExploitation?: boolean) => Promise<any>;
  engineStep: (target: string, step: string, sessionId: string) => Promise<any>;
  engineChat: (messages: { role: string; content: string }[], systemPrompt?: string) => Promise<{ response: string }>;
  engineRunTool: (tool: string, args: string[], target: string, sessionId: string) => Promise<any>;
  engineListModels: () => Promise<string[]>;
  engineGetFindings: (sessionId: string) => Promise<any[]>;
}

declare global {
  interface Window {
    pentestTriad: PentestAPI;
  }
}
