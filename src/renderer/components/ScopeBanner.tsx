interface Props {
  target: string;
  authorized: boolean;
}

export function ScopeBanner({ target, authorized }: Props) {
  return (
    <div className={`px-4 py-1.5 flex items-center justify-between text-xs ${
      authorized ? 'bg-emerald-500/10 border-b border-emerald-500/20' : 'bg-rose-500/10 border-b border-rose-500/20'
    }`}>
      <div className="flex items-center gap-3">
        <span className="font-mono text-gray-500">SCOPE:</span>
        <span className="font-mono font-bold text-gray-200">{target || 'Not set'}</span>
        {authorized && (
          <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-400 text-[10px] font-bold uppercase">
            Enforced
          </span>
        )}
      </div>
      <div className="flex items-center gap-4 text-gray-500">
        <span>Off-scope refusal: ON</span>
        <span>Sandbox: Docker</span>
        <span>Approval: Required</span>
      </div>
    </div>
  );
}
