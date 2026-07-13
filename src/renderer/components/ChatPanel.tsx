import { useState, useRef, useEffect } from 'react';
import { ChatMessage } from '../../shared/types';

interface Props {
  onSend: (message: string) => Promise<string>;
  agentName: string;
}

export function ChatPanel({ onSend, agentName }: Props) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content: `Welcome to Pentest Triad. I'm ${agentName}, your pentest lead.\n\nI'll guide you through a phased methodology: Pre-Recon → Recon → Vuln Analysis → Exploitation → Reporting.\n\nWhat would you like to do first?`,
      timestamp: Date.now()
    }
  ]);
  const [input, setInput] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages]);

  const handleSend = async () => {
    if (!input.trim() || isTyping) return;

    const userMsg = input.trim();
    setInput('');
    setIsTyping(true);

    setMessages(prev => [...prev, {
      role: 'user',
      content: userMsg,
      timestamp: Date.now()
    }]);

    try {
      const response = await onSend(userMsg);
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: response,
        timestamp: Date.now()
      }]);
    } catch (err: any) {
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: `Error: ${err.message}`,
        timestamp: Date.now()
      }]);
    } finally {
      setIsTyping(false);
    }
  };

  const quickActions = [
    { label: 'Start Recon', prompt: 'Begin reconnaissance phase. What tools should we run first?' },
    { label: 'Analyze Output', prompt: 'Analyze the last tool output and suggest next steps.' },
    { label: 'Check Scope', prompt: 'Review our current scope and methodology progress.' },
    { label: 'Generate Report', prompt: 'Generate a preliminary findings report.' },
  ];

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="px-4 py-2 bg-gray-900 border-b border-gray-800 flex items-center justify-between">
        <span className="text-xs font-semibold text-cyan-400 uppercase tracking-wider">
          {agentName} (Methodology Lead)
        </span>
        <span className="text-[10px] text-gray-600">Hermes Agent</span>
      </div>

      {/* Messages */}
      <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-4">
        {messages.map((msg, idx) => (
          <div key={idx} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
            <div className={`max-w-[90%] rounded-lg px-3 py-2 text-xs leading-relaxed ${
              msg.role === 'user'
                ? 'bg-cyan-500/10 border border-cyan-500/20 text-cyan-100'
                : 'bg-gray-850 border border-gray-800 text-gray-300'
            }`}>
              {msg.role === 'assistant' && (
                <div className="flex items-center gap-1.5 mb-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                  <span className="text-[10px] font-bold text-cyan-400">{agentName}</span>
                </div>
              )}
              <div className="whitespace-pre-wrap">{msg.content}</div>
            </div>
          </div>
        ))}
        {isTyping && (
          <div className="flex justify-start">
            <div className="bg-gray-850 border border-gray-800 rounded-lg px-3 py-2">
              <div className="flex gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-gray-600 animate-bounce" style={{ animationDelay: '0ms' }} />
                <span className="w-1.5 h-1.5 rounded-full bg-gray-600 animate-bounce" style={{ animationDelay: '150ms' }} />
                <span className="w-1.5 h-1.5 rounded-full bg-gray-600 animate-bounce" style={{ animationDelay: '300ms' }} />
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Quick Actions */}
      <div className="px-4 py-2 bg-gray-900 border-t border-gray-800 flex gap-2 overflow-x-auto">
        {quickActions.map(action => (
          <button
            key={action.label}
            onClick={() => { setInput(action.prompt); }}
            className="px-2 py-1 rounded bg-gray-800 hover:bg-gray-750 text-[10px] text-gray-400 hover:text-gray-200 transition-colors whitespace-nowrap"
          >
            {action.label}
          </button>
        ))}
      </div>

      {/* Input */}
      <div className="p-3 bg-gray-900 border-t border-gray-800">
        <div className="flex gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSend()}
            placeholder="Ask Hermes about methodology, tools, or findings..."
            className="flex-1 px-3 py-2 bg-gray-950 border border-gray-800 rounded text-xs text-gray-200 placeholder-gray-600 focus:outline-none focus:border-cyan-500/30"
          />
          <button
            onClick={handleSend}
            disabled={!input.trim() || isTyping}
            className="px-4 py-2 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 rounded text-xs font-semibold disabled:opacity-30 transition-all"
          >
            Send
          </button>
        </div>
      </div>
    </div>
  );
}
