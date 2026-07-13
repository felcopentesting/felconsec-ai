import { spawn } from 'child_process';
import path from 'path';
import { app, BrowserWindow } from 'electron';
import { 
  Session, PentestPhase, ToolCall, ToolResult 
} from '../shared/types';
import { toolRunner } from './tool-runner';
import { openrouterClient } from './openrouter-client';
import { 
  parseNmapOutput, parseGobusterOutput, parseWhoisOutput, parseDigOutput,
  parseNiktoOutput, parseSSLScanOutput, parseWhatWebOutput, parseGenericOutput,
  ParsedFinding, ParsedAsset, ToolOutput
} from './parsers';
import { getSession, updateSessionPhase, addFinding, addChatMessage } from './database';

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
  estimatedTime: number; // seconds
  skippable: boolean;
  parser: (tool: string, raw: string) => ToolOutput;
}

export interface PipelineState {
  phase: PipelinePhase;
  currentStep: number;
  totalSteps: number;
  steps: PipelineStep[];
  completedSteps: string[];
  skippedSteps: string[];
  allFindings: ParsedFinding[];
  allAssets: ParsedAsset[];
  taskList: GeneratedTask[];
  progress: number; // 0-100
  statusMessage: string;
  isRunning: boolean;
  error?: string;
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

const PIPELINE_STEPS: PipelineStep[] = [
  // === PHASE 1: Asset Analysis ===
  {
    id: 'whois',
    name: 'WHOIS Lookup',
    tool: 'whois',
    args: [],
    phase: 'asset_analysis',
    description: 'Gathering domain registration, organization, and netblock information',
    estimatedTime: 15,
    skippable: false,
    parser: parseWhoisOutput
  },
  {
    id: 'dig',
    name: 'DNS Enumeration',
    tool: 'dig',
    args: ['ANY', '+noall', '+answer'],
    phase: 'asset_analysis',
    description: 'Resolving DNS records, subdomains, MX, and TXT records',
    estimatedTime: 20,
    skippable: false,
    parser: parseDigOutput
  },
  {
    id: 'whatweb',
    name: 'Technology Fingerprinting',
    tool: 'whatweb',
    args: ['-a', '3'],
    phase: 'asset_analysis',
    description: 'Identifying web technologies, frameworks, and plugins',
    estimatedTime: 30,
    skippable: true,
    parser: parseWhatWebOutput
  },

  // === PHASE 2: Interface Acquisition ===
  {
    id: 'nmap-quick',
    name: 'Nmap Quick Scan',
    tool: 'nmap',
    args: ['-sS', '-T4', '--top-ports', '1000', '-sV'],
    phase: 'interface_acquisition',
    description: 'Fast SYN scan of top 1000 ports with service detection',
    estimatedTime: 120,
    skippable: false,
    parser: parseNmapOutput
  },
  {
    id: 'nmap-full',
    name: 'Nmap Full Port Scan',
    tool: 'nmap',
    args: ['-p-', '-sV', '-sC', '-O', '--script', 'vulners'],
    phase: 'interface_acquisition',
    description: 'Comprehensive port scan with OS detection and vulnerability scripts',
    estimatedTime: 300,
    skippable: true,
    parser: parseNmapOutput
  },
  {
    id: 'gobuster',
    name: 'Directory Enumeration',
    tool: 'gobuster',
    args: ['dir', '-w', '/usr/share/wordlists/dirb/common.txt', '-t', '50'],
    phase: 'interface_acquisition',
    description: 'Brute-forcing directories and endpoints',
    estimatedTime: 180,
    skippable: true,
    parser: parseGobusterOutput
  },
  {
    id: 'ffuf',
    name: 'API/Path Fuzzing',
    tool: 'ffuf',
    args: ['-w', '/usr/share/wordlists/dirb/common.txt', '-mc', '200,301,302,403', '-t', '50'],
    phase: 'interface_acquisition',
    description: 'Fuzzing for hidden APIs, paths, and endpoints',
    estimatedTime: 180,
    skippable: true,
    parser: parseGenericOutput
  },

  // === PHASE 3: Risk Screening ===
  {
    id: 'nikto',
    name: 'Nikto Web Scan',
    tool: 'nikto',
    args: ['-h'],
    phase: 'risk_screening',
    description: 'Scanning for known web vulnerabilities and misconfigurations',
    estimatedTime: 300,
    skippable: true,
    parser: parseNiktoOutput
  },
  {
    id: 'sslscan',
    name: 'SSL/TLS Analysis',
    tool: 'sslscan',
    args: ['--no-failed'],
    phase: 'risk_screening',
    description: 'Analyzing SSL/TLS configuration for weak protocols and ciphers',
    estimatedTime: 60,
    skippable: true,
    parser: parseSSLScanOutput
  },
  {
    id: 'wafw00f',
    name: 'WAF Detection',
    tool: 'wafw00f',
    args: [],
    phase: 'risk_screening',
    description: 'Detecting Web Application Firewalls',
    estimatedTime: 30,
    skippable: true,
    parser: parseGenericOutput
  },
];

export class AutoReconPipeline {
  private state: PipelineState;
  private sessionId: string;
  private mainWindow: BrowserWindow | null;
  private modelOverride?: string;
  private abortController: AbortController | null = null;

  constructor(sessionId: string, mainWindow: BrowserWindow | null, modelOverride?: string) {
    this.sessionId = sessionId;
    this.mainWindow = mainWindow;
    this.modelOverride = modelOverride;
    this.state = {
      phase: 'idle',
      currentStep: 0,
      totalSteps: PIPELINE_STEPS.length,
      steps: PIPELINE_STEPS,
      completedSteps: [],
      skippedSteps: [],
      allFindings: [],
      allAssets: [],
      taskList: [],
      progress: 0,
      statusMessage: 'Ready to start automated reconnaissance',
      isRunning: false
    };
  }

  getState(): PipelineState {
    return { ...this.state };
  }

  async start(): Promise<void> {
    if (this.state.isRunning) return;

    this.state.isRunning = true;
    this.state.phase = 'asset_analysis';
    this.state.currentStep = 0;
    this.state.completedSteps = [];
    this.state.skippedSteps = [];
    this.state.allFindings = [];
    this.state.allAssets = [];
    this.state.taskList = [];
    this.state.progress = 0;
    this.state.error = undefined;

    this.broadcastState();

    try {
      for (let i = 0; i < PIPELINE_STEPS.length; i++) {
        if (this.abortController?.signal.aborted) break;

        const step = PIPELINE_STEPS[i];
        this.state.currentStep = i;
        this.state.statusMessage = `Running: ${step.name} — ${step.description}`;
        this.broadcastState();

        // Log to chat
        addChatMessage(this.sessionId, 'assistant', 
          `🔄 **${step.name}** — ${step.description}\n\nEstimated time: ~${step.estimatedTime}s`,
          { type: 'pipeline-step', stepId: step.id, phase: step.phase }
        );

        // Execute tool
        const result = await this.executeStep(step);

        if (result) {
          this.state.completedSteps.push(step.id);
          this.state.allFindings.push(...result.findings);
          this.state.allAssets.push(...result.assets);

          // Store findings to DB
          result.findings.forEach(f => {
            addFinding({
              sessionId: this.sessionId,
              severity: f.severity,
              title: f.title,
              description: f.description,
              evidence: f.evidence,
              tool: step.tool,
              cwe: f.metadata?.cwe,
              cvss: f.metadata?.cvss,
              phase: this.mapPhaseToPentestPhase(step.phase)
            });
          });

          // Log findings
          if (result.findings.length > 0) {
            addChatMessage(this.sessionId, 'assistant',
              `✅ **${step.name} complete** — Found ${result.findings.length} issues, ${result.assets.length} assets\n\n${result.summary}`,
              { type: 'pipeline-result', stepId: step.id }
            );
          } else {
            addChatMessage(this.sessionId, 'assistant',
              `✅ **${step.name} complete** — ${result.summary}`,
              { type: 'pipeline-result', stepId: step.id }
            );
          }
        }

        this.state.progress = Math.round(((i + 1) / PIPELINE_STEPS.length) * 100);
        this.broadcastState();
      }

      // Phase 4: AI Analysis
      this.state.phase = 'ai_analysis';
      this.state.statusMessage = 'Analyzing all reconnaissance data with AI...';
      this.broadcastState();

      addChatMessage(this.sessionId, 'assistant',
        '🧠 **AI Analysis Phase** — Analyzing all collected data to deduce the best penetration testing path...',
        { type: 'pipeline-phase', phase: 'ai_analysis' }
      );

      await this.runAIAnalysis();

      // Phase 5: Task Generation
      this.state.phase = 'task_generation';
      this.state.statusMessage = 'Generating prioritized task list...';
      this.broadcastState();

      await this.generateTaskList();

      this.state.phase = 'completed';
      this.state.statusMessage = 'Automated reconnaissance complete. Task list generated.';
      this.state.isRunning = false;
      this.state.progress = 100;

      // Update session phase
      updateSessionPhase(this.sessionId, 'recon');

      addChatMessage(this.sessionId, 'assistant',
        `🎯 **Reconnaissance Complete!**\n\n` +
        `**Summary:**\n` +
        `- ${this.state.allAssets.length} assets discovered\n` +
        `- ${this.state.allFindings.length} findings identified\n` +
        `- ${this.state.taskList.length} tasks generated\n\n` +
        `Review the task list and click "Start Pentest" to begin the engagement.`,
        { type: 'pipeline-complete' }
      );

    } catch (err: any) {
      this.state.phase = 'error';
      this.state.error = err.message;
      this.state.isRunning = false;

      addChatMessage(this.sessionId, 'assistant',
        `❌ **Pipeline Error:** ${err.message}`,
        { type: 'pipeline-error' }
      );
    }

    this.broadcastState();
  }

  skipStep(stepId: string): void {
    const step = PIPELINE_STEPS.find(s => s.id === stepId);
    if (step && step.skippable && !this.state.completedSteps.includes(stepId)) {
      this.state.skippedSteps.push(stepId);
      this.state.statusMessage = `Skipped: ${step.name}`;

      addChatMessage(this.sessionId, 'assistant',
        `⏭️ **Skipped:** ${step.name}`,
        { type: 'pipeline-skip', stepId }
      );

      this.broadcastState();
    }
  }

  stop(): void {
    this.abortController?.abort();
    this.state.isRunning = false;
    this.state.statusMessage = 'Pipeline stopped by user';
    this.broadcastState();
  }

  private async executeStep(step: PipelineStep): Promise<ToolOutput | null> {
    const session = getSession(this.sessionId);
    if (!session) throw new Error('Session not found');

    const toolCall: ToolCall = {
      tool: step.tool,
      args: step.args,
      target: session.target,
      sessionId: this.sessionId,
      requiresApproval: false, // Pipeline steps auto-approved
      reason: step.description
    };

    return new Promise((resolve, reject) => {
      let output = '';

      toolRunner.runTool(toolCall, (data) => {
        output += data;
        this.mainWindow?.webContents.send('pipeline-tool-output', { stepId: step.id, data });
      }).then((result) => {
        const parsed = step.parser(step.tool, result.output);
        resolve(parsed);
      }).catch(reject);
    });
  }

  private async runAIAnalysis(): Promise<void> {
    const session = getSession(this.sessionId);
    if (!session) return;

    // Build comprehensive analysis prompt
    const assetsSummary = this.state.allAssets.map(a => 
      `[${a.type}] ${a.value} ${a.metadata ? JSON.stringify(a.metadata) : ''}`
    ).join('\n');

    const findingsSummary = this.state.allFindings.map(f => 
      `[${f.severity}] ${f.title}: ${f.description}`
    ).join('\n');

    const prompt = `You are a senior penetration tester analyzing reconnaissance results for ${session.target}.

**ASSETS DISCOVERED:**
${assetsSummary || 'No assets discovered'}

**FINDINGS:**
${findingsSummary || 'No findings yet'}

**YOUR TASK:**
1. Identify the attack surface (web, API, infrastructure, etc.)
2. Note any "smoking guns" (default creds, exposed admin panels, known CVEs, weak SSL, etc.)
3. Assess the overall security posture
4. Recommend the best penetration testing path

Be concise but thorough. Focus on actionable intelligence.`;

    try {
      const effectiveModel = this.modelOverride || session.model;
      const analysis = await openrouterClient.generate(effectiveModel, prompt);

      addChatMessage(this.sessionId, 'assistant',
        `🧠 **AI Analysis Results**\n\n${analysis}`,
        { type: 'ai-analysis' }
      );

    } catch (err) {
      console.error('AI analysis failed:', err);
    }
  }

  private async generateTaskList(): Promise<void> {
    const session = getSession(this.sessionId);
    if (!session) return;

    const assetsSummary = this.state.allAssets.map(a => 
      `[${a.type}] ${a.value}`
    ).join('\n');

    const findingsSummary = this.state.allFindings.map(f => 
      `[${f.severity}] ${f.title}`
    ).join('\n');

    const prompt = `You are a penetration testing task planner. Based on the reconnaissance results for ${session.target}, generate a prioritized task list.

**ASSETS:**
${assetsSummary || 'No assets'}

**FINDINGS:**
${findingsSummary || 'No findings'}

**RULES:**
1. Order by exploitability: Quick Wins first, then Complex Chains
2. Group by attack surface: Web → API → Infrastructure → Post-Exploitation
3. For each task specify: name, tool, target, args, rationale, expected outcome
4. Flag "smoking guns" with smokingGun: true
5. Use only these tools: nmap, sqlmap, gobuster, ffuf, nikto, curl, sslscan, wpscan, enum4linux
6. Tasks should map to pentest phases: recon → vuln-analysis → exploitation

**OUTPUT FORMAT (JSON):**
{
  "tasks": [
    {
      "name": "Task Name",
      "tool": "tool_name",
      "target": "target",
      "args": ["arg1", "arg2"],
      "rationale": "why this task",
      "expectedOutcome": "what we expect to find",
      "phase": "recon|vuln-analysis|exploitation",
      "priority": 1,
      "smokingGun": false
    }
  ]
}

Return ONLY valid JSON. No markdown, no explanation.`;

    try {
      const effectiveModel = this.modelOverride || session.model;
      const response = await openrouterClient.generate(effectiveModel, prompt);

      // Extract JSON from response
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        const data = JSON.parse(jsonMatch[0]);
        this.state.taskList = (data.tasks || []).map((t: any, idx: number) => ({
          id: `task-${idx}`,
          priority: t.priority || idx + 1,
          name: t.name,
          tool: t.tool,
          target: t.target || session.target,
          args: t.args || [],
          rationale: t.rationale,
          expectedOutcome: t.expectedOutcome,
          phase: t.phase || 'recon',
          dependencies: t.dependencies || [],
          smokingGun: t.smokingGun || false
        }));
      }
    } catch (err) {
      console.error('Task generation failed:', err);
      // Fallback task list
      this.state.taskList = this.generateFallbackTasks(session);
    }
  }

  private generateFallbackTasks(session: Session): GeneratedTask[] {
    const tasks: GeneratedTask[] = [];

    // Check for web services
    const webServices = this.state.allAssets.filter(a => 
      a.type === 'service' && (a.value.includes('http') || a.value.includes('web'))
    );

    if (webServices.length > 0 || this.state.allAssets.some(a => a.type === 'port' && a.value.includes('80'))) {
      tasks.push({
        id: 'task-web-1',
        priority: 1,
        name: 'Deep Web Vulnerability Scan',
        tool: 'nikto',
        target: session.target,
        args: ['-h', '-C', 'all'],
        rationale: 'Web service detected. Deep scan for known vulnerabilities.',
        expectedOutcome: 'List of known web vulnerabilities and misconfigurations',
        phase: 'vuln-analysis',
        dependencies: [],
        smokingGun: false
      });

      tasks.push({
        id: 'task-web-2',
        priority: 2,
        name: 'SQL Injection Testing',
        tool: 'sqlmap',
        target: session.target,
        args: ['--batch', '--level=3', '--risk=2', '--forms'],
        rationale: 'Test web forms and parameters for SQL injection vulnerabilities',
        expectedOutcome: 'Confirmed SQL injection points or negative result',
        phase: 'vuln-analysis',
        dependencies: ['task-web-1'],
        smokingGun: false
      });
    }

    // Check for SSL issues
    const sslFindings = this.state.allFindings.filter(f => f.title.includes('SSL') || f.title.includes('TLS'));
    if (sslFindings.length > 0) {
      tasks.push({
        id: 'task-ssl-1',
        priority: 1,
        name: 'Deep SSL/TLS Analysis',
        tool: 'testssl',
        target: session.target,
        args: ['--full'],
        rationale: 'SSL/TLS weaknesses detected. Comprehensive analysis needed.',
        expectedOutcome: 'Detailed SSL/TLS vulnerability report',
        phase: 'vuln-analysis',
        dependencies: [],
        smokingGun: sslFindings.some(f => f.severity === 'critical')
      });
    }

    // Default recon task
    if (tasks.length === 0) {
      tasks.push({
        id: 'task-default-1',
        priority: 1,
        name: 'Comprehensive Port Scan',
        tool: 'nmap',
        target: session.target,
        args: ['-p-', '-sV', '-sC', '-A'],
        rationale: 'No specific attack surface identified. Full port scan recommended.',
        expectedOutcome: 'Complete service and version enumeration',
        phase: 'recon',
        dependencies: [],
        smokingGun: false
      });
    }

    return tasks;
  }

  private mapPhaseToPentestPhase(phase: PipelinePhase): PentestPhase {
    switch (phase) {
      case 'asset_analysis': return 'pre-recon';
      case 'interface_acquisition': return 'recon';
      case 'risk_screening': return 'vuln-analysis';
      default: return 'recon';
    }
  }

  private broadcastState(): void {
    this.mainWindow?.webContents.send('pipeline-state-change', this.state);
  }
}

// Global pipeline registry
const pipelines: Map<string, AutoReconPipeline> = new Map();

export function getPipeline(sessionId: string): AutoReconPipeline | undefined {
  return pipelines.get(sessionId);
}

export function createPipeline(sessionId: string, mainWindow: BrowserWindow | null, modelOverride?: string): AutoReconPipeline {
  const pipeline = new AutoReconPipeline(sessionId, mainWindow, modelOverride);
  pipelines.set(sessionId, pipeline);
  return pipeline;
}

export function destroyPipeline(sessionId: string): void {
  const pipeline = pipelines.get(sessionId);
  if (pipeline) {
    pipeline.stop();
    pipelines.delete(sessionId);
  }
}
