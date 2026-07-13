import { useState, useEffect, useRef } from 'react';
import { PipelineState, PipelinePhase, GeneratedTask, PentestPhase } from '../../shared/types';
import { useModels } from '../hooks/useModelSelection';

interface Props {
  sessionId: string;
  onTaskExecute: (taskId: string) => void;
  onStartPentest: () => void;
}

const PHASE_LABELS: Record<PipelinePhase, { label: string; color: string; icon: string }> = {
  idle: { label: 'Ready', color: 'text-gray-400', icon: '◉' },
  asset_analysis: { label: 'Asset Analysis', color: 'text-blue-400', icon: '◎' },
  interface_acquisition: { label: 'Interface Acquisition', color: 'text-emerald-400', icon: '◎' },
  risk_screening: { label: 'Risk Screening', color: 'text-amber-400', icon: '◎' },
  ai_analysis: { label: 'AI Analysis', color: 'text-purple-400', icon: '◉' },
  task_generation: { label: 'Task Generation', color: 'text-cyan-400', icon: '◉' },
  completed: { label: 'Completed', color: 'text-emerald-400', icon: '✓' },
  error: { label: 'Error', color: 'text-rose-400', icon: '✗' },
};

const PHASE_ORDER: PipelinePhase[] = [
  'idle', 'asset_analysis', 'interface_acquisition', 'risk_screening', 
  'ai_analysis', 'task_generation', 'completed'
];

export function AutoReconPipeline({ sessionId, onTaskExecute, onStartPentest }: Props) {
  const { selectedAgent, models } = useModels();
  const [state, setState] = useState<PipelineState | null>(null);
  const [isExpanded, setIsExpanded] = useState(true);
  const [selectedTask, setSelectedTask] = useState<GeneratedTask | null>(null);
  const [liveOutput, setLiveOutput] = useState<Record<string, string>>({});
  const pollRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    // Poll for state updates
    const poll = async () => {
      try {
        const newState = await window.pentestTriad.pipelineState(sessionId);
        setState(newState);
      } catch (err) {
        console.error('Failed to get pipeline state:', err);
      }
    };

    poll();
    pollRef.current = setInterval(poll, 1000);

    // Listen for real-time state changes
    const cleanup1 = window.pentestTriad.onPipelineStateChange((newState: PipelineState) => {
      setState(newState);
    });

    const cleanup2 = window.pentestTriad.onPipelineToolOutput((data: { stepId: string; data: string }) => {
      setLiveOutput(prev => ({
        ...prev,
        [data.stepId]: (prev[data.stepId] || '') + data.data
      }));
    });

    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
      cleanup1();
      cleanup2();
    };
  }, [sessionId]);

  const startPipeline = async () => {
    const activeModel = models[selectedAgent];
    await window.pentestTriad.pipelineStart(sessionId, activeModel);
  };

  const stopPipeline = async () => {
    await window.pentestTriad.pipelineStop(sessionId);
  };

  const skipStep = async (stepId: string) => {
    await window.pentestTriad.pipelineSkip(sessionId, stepId);
  };

  const executeTask = async (taskId: string) => {
    await onTaskExecute(taskId);
  };

  if (!state) {
    return (
      <div className="p-4 bg-gray-900 border-b border-gray-800">
        <div className="text-xs text-gray-500">Loading pipeline...</div>
      </div>
    );
  }

  const currentPhaseInfo = PHASE_LABELS[state.phase];
  const isRunning = state.isRunning;
  const isCompleted = state.phase === 'completed';
  const hasError = state.phase === 'error';

  return (
    <div className="bg-gray-900 border-b border-gray-800">
      {/* Header */}
      <div 
        className="px-4 py-3 flex items-center justify-between cursor-pointer hover:bg-gray-850 transition-colors"
        onClick={() => setIsExpanded(!isExpanded)}
      >
        <div className="flex items-center gap-3">
          <span className={`text-lg ${currentPhaseInfo.color}`}>{currentPhaseInfo.icon}</span>
          <div>
            <div className="text-xs font-bold text-gray-200 uppercase tracking-wider">
              AutoRecon Pipeline
            </div>
            <div className={`text-[10px] ${currentPhaseInfo.color}`}>
              {isRunning ? 'Running: ' : ''}{state.statusMessage}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {/* Progress */}
          {isRunning && (
            <div className="flex items-center gap-2">
              <div className="w-32 h-1.5 bg-gray-800 rounded-full overflow-hidden">
                <div 
                  className="h-full bg-cyan-400 rounded-full transition-all duration-500"
                  style={{ width: `${state.progress}%` }}
                />
              </div>
              <span className="text-[10px] text-gray-500">{state.progress}%</span>
            </div>
          )}

          {/* Controls */}
          <div className="flex items-center gap-2">
            {state.phase === 'idle' && (
              <button
                onClick={(e) => { e.stopPropagation(); startPipeline(); }}
                className="px-3 py-1 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 rounded text-[10px] font-bold transition-all"
              >
                ▶ Start AutoRecon
              </button>
            )}
            {isRunning && (
              <button
                onClick={(e) => { e.stopPropagation(); stopPipeline(); }}
                className="px-3 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-400 rounded text-[10px] font-bold transition-all"
              >
                ⏹ Stop
              </button>
            )}
            {isCompleted && (
              <button
                onClick={(e) => { e.stopPropagation(); onStartPentest(); }}
                className="px-3 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-400 rounded text-[10px] font-bold transition-all"
              >
                → Start Pentest
              </button>
            )}
            <span className="text-gray-600 text-xs">{isExpanded ? '▼' : '▶'}</span>
          </div>
        </div>
      </div>

      {/* Expanded Content */}
      {isExpanded && (
        <div className="px-4 pb-4 space-y-4">
          {/* Phase Timeline */}
          <div className="flex items-center gap-1 pt-2">
            {PHASE_ORDER.map((phase, idx) => {
              const phaseInfo = PHASE_LABELS[phase];
              const isActive = phase === state.phase;
              const isPast = PHASE_ORDER.indexOf(state.phase) > idx;
              const isFuture = PHASE_ORDER.indexOf(state.phase) < idx && state.phase !== 'completed';

              return (
                <div key={phase} className="flex-1 flex flex-col items-center gap-1">
                  <div className={`w-full h-1 rounded-full ${
                    isActive ? 'bg-cyan-400' : isPast ? 'bg-emerald-500/50' : 'bg-gray-800'
                  }`} />
                  <span className={`text-[9px] font-medium ${
                    isActive ? phaseInfo.color : isPast ? 'text-gray-400' : 'text-gray-700'
                  }`}>
                    {phaseInfo.label}
                  </span>
                </div>
              );
            })}
          </div>

          {/* Steps Grid */}
          {state.steps.length > 0 && (
            <div className="grid grid-cols-3 gap-2">
              {state.steps.map((step, idx) => {
                const isCompleted = state.completedSteps.includes(step.id);
                const isSkipped = state.skippedSteps.includes(step.id);
                const isCurrent = idx === state.currentStep && isRunning;

                return (
                  <div 
                    key={step.id}
                    className={`p-2 rounded border text-[10px] transition-all ${
                      isCurrent 
                        ? 'border-cyan-500/30 bg-cyan-500/5 animate-pulse' 
                        : isCompleted
                        ? 'border-emerald-500/20 bg-emerald-500/5'
                        : isSkipped
                        ? 'border-gray-700 bg-gray-900 opacity-50'
                        : 'border-gray-800 bg-gray-900'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span className={`font-bold ${
                        isCurrent ? 'text-cyan-400' : isCompleted ? 'text-emerald-400' : 'text-gray-500'
                      }`}>
                        {isCompleted ? '✓' : isSkipped ? '⊘' : isCurrent ? '◉' : '○'} {step.name}
                      </span>
                      {step.skippable && !isCompleted && !isSkipped && (
                        <button
                          onClick={() => skipStep(step.id)}
                          className="text-gray-600 hover:text-gray-400 transition-colors"
                          title="Skip step"
                        >
                          ⏭
                        </button>
                      )}
                    </div>
                    <div className="text-gray-500 leading-tight">{step.description}</div>
                    <div className="text-gray-600 mt-1">~{step.estimatedTime}s</div>

                    {/* Live Output Preview */}
                    {isCurrent && liveOutput[step.id] && (
                      <div className="mt-2 p-1.5 bg-gray-950 rounded border border-gray-800 max-h-24 overflow-y-auto">
                        <pre className="text-[9px] text-gray-400 whitespace-pre-wrap">
                          {liveOutput[step.id].slice(-500)}
                        </pre>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* Summary Stats */}
          {(state.allAssets.length > 0 || state.allFindings.length > 0) && (
            <div className="flex gap-4 p-3 bg-gray-850 rounded border border-gray-800">
              <div className="text-center">
                <div className="text-lg font-bold text-cyan-400">{state.allAssets.length}</div>
                <div className="text-[9px] text-gray-500 uppercase">Assets</div>
              </div>
              <div className="text-center">
                <div className="text-lg font-bold text-rose-400">{state.allFindings.length}</div>
                <div className="text-[9px] text-gray-500 uppercase">Findings</div>
              </div>
              <div className="text-center">
                <div className="text-lg font-bold text-emerald-400">{state.completedSteps.length}</div>
                <div className="text-[9px] text-gray-500 uppercase">Steps Done</div>
              </div>
              <div className="text-center">
                <div className="text-lg font-bold text-amber-400">{state.taskList.length}</div>
                <div className="text-[9px] text-gray-500 uppercase">Tasks</div>
              </div>
            </div>
          )}

          {/* Task List */}
          {state.taskList.length > 0 && (
            <div>
              <div className="text-xs font-bold text-gray-300 uppercase tracking-wider mb-2">
                🎯 Generated Task List
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {state.taskList.sort((a, b) => a.priority - b.priority).map(task => (
                  <div 
                    key={task.id}
                    onClick={() => setSelectedTask(selectedTask?.id === task.id ? null : task)}
                    className={`p-3 rounded border cursor-pointer transition-all ${
                      task.smokingGun 
                        ? 'border-rose-500/30 bg-rose-500/5' 
                        : 'border-gray-800 bg-gray-850 hover:border-gray-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${
                          task.priority <= 2 ? 'bg-rose-500/20 text-rose-400' : 
                          task.priority <= 4 ? 'bg-amber-500/20 text-amber-400' : 
                          'bg-gray-700 text-gray-400'
                        }`}>
                          P{task.priority}
                        </span>
                        <span className="text-xs font-semibold text-gray-200">{task.name}</span>
                        {task.smokingGun && (
                          <span className="text-[9px] px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-400 font-bold animate-pulse">
                            🔥 SMOKING GUN
                          </span>
                        )}
                      </div>
                      <button
                        onClick={(e) => { e.stopPropagation(); executeTask(task.id); }}
                        className="px-2 py-0.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 rounded text-[10px] font-bold transition-all"
                      >
                        Run
                      </button>
                    </div>

                    <div className="mt-1 text-[10px] text-gray-500">
                      <span className="text-gray-400">Tool:</span> {task.tool} | 
                      <span className="text-gray-400"> Phase:</span> {task.phase} | 
                      <span className="text-gray-400"> Target:</span> {task.target}
                    </div>

                    {selectedTask?.id === task.id && (
                      <div className="mt-2 space-y-2 pt-2 border-t border-gray-800">
                        <div>
                          <span className="text-[10px] text-gray-500 font-semibold">Rationale:</span>
                          <p className="text-[10px] text-gray-400 mt-0.5">{task.rationale}</p>
                        </div>
                        <div>
                          <span className="text-[10px] text-gray-500 font-semibold">Expected Outcome:</span>
                          <p className="text-[10px] text-gray-400 mt-0.5">{task.expectedOutcome}</p>
                        </div>
                        <div className="text-[10px] text-gray-600 font-mono">
                          {task.tool} {task.args.join(' ')} {task.target}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Error Display */}
          {hasError && state.error && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/20">
              <div className="text-xs font-bold text-rose-400 mb-1">Pipeline Error</div>
              <div className="text-[10px] text-rose-300">{state.error}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
