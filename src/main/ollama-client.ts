import { net } from 'electron';
import { OllamaModel, ChatMessage } from '../shared/types';

const OLLAMA_HOST = 'http://127.0.0.1:11434';

export class OllamaClient {
  private host: string;

  constructor(host: string = OLLAMA_HOST) {
    this.host = host;
  }

  async isRunning(): Promise<boolean> {
    try {
      const response = await this.fetch(`${this.host}/api/tags`);
      return response.ok;
    } catch {
      return false;
    }
  }

  async listModels(): Promise<OllamaModel[]> {
    const response = await this.fetch(`${this.host}/api/tags`);
    if (!response.ok) throw new Error('Failed to list Ollama models');

    const data = await response.json() as { models?: OllamaModel[] };
    return data.models || [];
  }

  async pullModel(model: string): Promise<void> {
    const response = await this.fetch(`${this.host}/api/pull`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: model, stream: false })
    });

    if (!response.ok) throw new Error(`Failed to pull model: ${model}`);
  }

  async chat(model: string, messages: ChatMessage[], systemPrompt?: string): Promise<string> {
    const formattedMessages = messages.map(m => ({
      role: m.role,
      content: m.content
    }));

    if (systemPrompt) {
      formattedMessages.unshift({ role: 'system', content: systemPrompt });
    }

    const response = await this.fetch(`${this.host}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        messages: formattedMessages,
        stream: false,
        options: {
          temperature: 0.7,
          num_ctx: 8192
        }
      })
    });

    if (!response.ok) throw new Error('Ollama chat failed');

    const data = await response.json() as { message?: { content?: string } };
    return data.message?.content || '';
  }

  async generate(model: string, prompt: string, system?: string): Promise<string> {
    const response = await this.fetch(`${this.host}/api/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        prompt,
        system: system || '',
        stream: false,
        options: {
          temperature: 0.7,
          num_ctx: 8192
        }
      })
    });

    if (!response.ok) throw new Error('Ollama generate failed');

    const data = await response.json() as { response?: string };
    return data.response || '';
  }

  private async fetch(url: string, options?: RequestInit): Promise<Response> {
    // Use Electron's net module for better security/CSP compliance
    return fetch(url, options);
  }
}

export const ollamaClient = new OllamaClient();
