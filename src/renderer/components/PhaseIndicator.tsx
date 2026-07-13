import { PentestPhase } from '../../shared/types';

interface Props {
  phase: PentestPhase;
}

const PHASES: { id: PentestPhase; label: string; color: string; desc: string }[] = [
  { id: 'pre-recon', label: 'Pre-Recon', color: 'text-blue-400 bg-blue-500/10 border-blue-500/20', desc: 'Source analysis (offline)' },
  { id: 'recon', label: 'Recon', color: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20', desc: 'Service discovery' },
  { id: 'vuln-analysis', label: 'Vuln Analysis', color: 'text-amber-400 bg-amber-500/10 border-amber-500/20', desc: 'Bypass exhaustion' },
  { id: 'exploitation', label: 'Exploitation', color: 'text-orange-400 bg-orange-500/10 border-orange-500/20', desc: 'Proof-based only' },
  { id: 'reporting', label: 'Reporting', color: 'text-purple-400 bg-purple-500/10 border-purple-500/20', desc: 'No exploit, no report' },
  { id: 'completed', label: 'Completed', color: 'text-gray-400 bg-gray-500/10 border-gray-500/20', desc: 'Engagement finished' },
];

export function PhaseIndicator({ phase }: Props) {
  const currentIndex = PHASES.findIndex(p => p.id === phase);

  return (
    <div className="flex items-center gap-1">
      {PHASES.map((p, idx) => {
        const isActive = p.id === phase;
        const isPast = idx < currentIndex;

        return (
          <div key={p.id} className="flex items-center">
            <div
              className={`px-2 py-1 rounded text-[10px] font-bold uppercase tracking-wider border transition-all ${
                isActive ? p.color : isPast ? 'text-gray-500 bg-gray-800/50 border-gray-800' : 'text-gray-600 bg-gray-900 border-gray-800'
              }`}
              title={p.desc}
            >
              {p.label}
            </div>
            {idx < PHASES.length - 1 && (
              <div className={`w-3 h-px mx-0.5 ${isPast ? 'bg-emerald-500/50' : 'bg-gray-800'}`} />
            )}
          </div>
        );
      })}
    </div>
  );
}
