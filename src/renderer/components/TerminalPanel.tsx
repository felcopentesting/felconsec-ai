import { useRef, useEffect } from 'react';

interface Props {
  output: string;
  isRunning: boolean;
}

export function TerminalPanel({ output, isRunning }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [output]);

  return (
    <div className="flex flex-col h-3/5 border-b border-gray-800">
      {/* Header */}
      <div className="px-4 py-2 bg-gray-900 border-b border-gray-800 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-amber-400 uppercase tracking-wider">Pentest Terminal</span>
          {isRunning && (
            <span className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
              <span className="text-[10px] text-amber-400">Running</span>
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-gray-600">Docker Sandbox</span>
          <span className="text-[10px] text-gray-600">|</span>
          <span className="text-[10px] text-gray-600">Strict Mode</span>
        </div>
      </div>

      {/* Terminal Output */}
      <div 
        ref={scrollRef}
        className="flex-1 overflow-y-auto p-3 font-mono text-xs bg-gray-950"
      >
        <pre className="text-gray-300 whitespace-pre-wrap break-all leading-relaxed">
          {output || (
            <span className="text-gray-600">
              # Pentest Triad Terminal\n
              # All commands run in isolated Docker containers\n
              # Only allowed tools can be executed\n
              # Type a command or use the tool palette below\n
              $ 
            </span>
          )}
        </pre>
      </div>
    </div>
  );
}
