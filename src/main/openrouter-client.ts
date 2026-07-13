import { ChatMessage } from '../shared/types';

const OPENROUTER_API_BASE = 'https://openrouter.ai/api/v1';

function getApiKey(): string {
  // Check env var — works in Node/Electron main process
  return process.env.OPENROUTER_API_KEY || '';
}

// Pentest-relevant OpenRouter models the user can pick from
export const OPENROUTER_MODELS = [
  { id: 'anthropic/claude-sonnet-4', label: 'Claude Sonnet 4', desc: 'Best for complex reasoning & planning' },
  { id: 'openai/gpt-4o', label: 'GPT-4o', desc: 'General purpose, fast & accurate' },
  { id: 'google/gemini-2.0-flash-001', label: 'Gemini 2.0 Flash', desc: 'Quick analysis, low latency' },
  { id: 'anthropic/claude-3.5-haiku', label: 'Claude 3.5 Haiku', desc: 'Lightweight, fast responses' },
  { id: 'meta-llama/llama-3.3-70b-instruct', label: 'Llama 3.3 70B', desc: 'Strong open-source reasoning' },
] as const;

export class OpenRouterClient {
  private apiKey: string;

  constructor() {
    this.apiKey = getApiKey();
  }

  /** Check if API key is configured */
  isAvailable(): boolean {
    return this.apiKey.length > 0;
  }

  /** Fetch available models from OpenRouter */
  async listModels(): Promise<Array<{ id: string; name: string }>> {
    if (!this.isAvailable()) return [];
    const response = await fetch(`${OPENROUTER_API_BASE}/models`, {
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
    });
    if (!response.ok) return [];
    const data = await response.json() as { data?: Array<{ id: string; name: string }> };
    return data.data || [];
  }

  /** Chat completion (used by Hermes agent) */
  async chat(model: string, messages: ChatMessage[], systemPrompt?: string): Promise<string> {
    if (!this.isAvailable()) {
      return 'OpenRouter is not configured. Set OPENROUTER_API_KEY environment variable.';
    }

    const formattedMessages: Array<{ role: string; content: string }> = messages.map(m => ({
      role: m.role,
      content: m.content,
    }));

    if (systemPrompt) {
      formattedMessages.unshift({ role: 'system', content: systemPrompt });
    }

    const response = await fetch(`${OPENROUTER_API_BASE}/chat/completions`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
        'HTTP-Referer': 'https://pentest-triad.local',
        'X-Title': 'Pentest Triad',
      },
      body: JSON.stringify({
        model,
        messages: formattedMessages,
        temperature: 0.7,
        max_tokens: 4096,
      }),
    });

    if (!response.ok) {
      const errBody = await response.text().catch(() => '');
      throw new Error(`OpenRouter API error ${response.status}: ${errBody}`);
    }

    const data = await response.json() as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    return data.choices?.[0]?.message?.content || '';
  }

  /** Simple generate (prompt → response, used by pipeline) */
  async generate(model: string, prompt: string, system?: string): Promise<string> {
    return this.chat(model, [{ role: 'user', content: prompt, timestamp: Date.now() }], system);
  }
}

export const openrouterClient = new OpenRouterClient();
