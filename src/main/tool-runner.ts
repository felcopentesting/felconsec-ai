import { spawn, ChildProcess } from 'child_process';
import path from 'path';
import { app } from 'electron';
import { ToolCall, ToolResult } from '../shared/types';

// SECURITY: Hardcoded allowlist. NEVER execute arbitrary commands.
const ALLOWED_TOOLS = [
  'nmap', 'sqlmap', 'gobuster', 'ffuf', 'nikto', 'curl', 'dig', 'whois',
  'whatweb', 'wafw00f', 'dirb', 'dirsearch', 'sublist3r', 'amass',
  'enum4linux', 'ldapsearch', 'rpcclient', 'smbclient', 'snmpwalk',
  'sslscan', 'testssl', 'wpscan', 'joomscan', 'droopescan', 'cmsmap'
];

// Forbidden targets (prevent self-harm)
const FORBIDDEN_TARGETS = [
  '127.0.0.1', 'localhost', '0.0.0.0', '::1',
  '192.168.0.1', '192.168.1.1', '10.0.0.1', '172.16.0.1'
];

export class ToolRunner {
  private activeProcesses: Map<string, ChildProcess> = new Map();
  private workspaceDir: string;

  constructor() {
    this.workspaceDir = path.join(app.getPath('userData'), 'engagements');
  }

  async runTool(toolCall: ToolCall, onOutput: (data: string) => void): Promise<ToolResult> {
    // 1. Validate tool is in allowlist
    if (!ALLOWED_TOOLS.includes(toolCall.tool)) {
      throw new Error(`Tool "${toolCall.tool}" is not in the allowed tools list. Contact admin to add it.`);
    }

    // 2. Validate target is not forbidden
    if (FORBIDDEN_TARGETS.includes(toolCall.target)) {
      throw new Error(`Target "${toolCall.target}" is in the forbidden list. This protects your own system.`);
    }

    // 3. Sanitize arguments (no shell injection)
    const sanitizedArgs = toolCall.args.map(arg => {
      // Remove shell metacharacters
      return arg.replace(/[;&|`$(){}[\]<>\\]/g, '');
    });

    const startTime = Date.now();

    // 4. Run in Docker sandbox
    const evidenceDir = path.join(this.workspaceDir, toolCall.sessionId, 'evidence');
    const dockerArgs = [
      'run', '--rm',
      '--network', 'pentest-net',
      '-v', `${evidenceDir}:/evidence:rw`,
      '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges:true',
      '--read-only',
      '--tmpfs', '/tmp:noexec,nosuid,size=100m',
      '--user', '1000:1000',
      'pentest-toolbox:latest',
      toolCall.tool, ...sanitizedArgs, toolCall.target
    ];

    return new Promise((resolve, reject) => {
      const proc = spawn('docker', dockerArgs, {
        env: { ...process.env, DOCKER_CLI_EXPERIMENTAL: 'enabled' }
      });

      this.activeProcesses.set(toolCall.sessionId, proc);

      let output = '';
      let errorOutput = '';

      proc.stdout.on('data', (data) => {
        const chunk = data.toString();
        output += chunk;
        onOutput(chunk);
      });

      proc.stderr.on('data', (data) => {
        const chunk = data.toString();
        errorOutput += chunk;
        onOutput(chunk); // Stream stderr too for live terminal
      });

      proc.on('error', (err) => {
        this.activeProcesses.delete(toolCall.sessionId);
        reject(new Error(`Failed to start tool: ${err.message}`));
      });

      proc.on('close', (code) => {
        this.activeProcesses.delete(toolCall.sessionId);
        const duration = Date.now() - startTime;

        const fullOutput = output + (errorOutput ? `\n\n[STDERR]\n${errorOutput}` : '');

        resolve({
          output: fullOutput,
          exitCode: code || 0,
          duration
        });
      });
    });
  }

  stopTool(sessionId: string): void {
    const proc = this.activeProcesses.get(sessionId);
    if (proc) {
      proc.kill('SIGTERM');
      // Force kill after 5 seconds
      setTimeout(() => {
        if (!proc.killed) proc.kill('SIGKILL');
      }, 5000);
      this.activeProcesses.delete(sessionId);
    }
  }

  isToolRunning(sessionId: string): boolean {
    return this.activeProcesses.has(sessionId);
  }
}

export const toolRunner = new ToolRunner();
