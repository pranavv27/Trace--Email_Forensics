import React, { useState } from 'react';

interface RiskScoreProps {
  score: number;
  breakdown?: Record<string, number> | null;
  showBar?: boolean;
}

export const RiskScore: React.FC<RiskScoreProps> = ({ score, breakdown, showBar = true }) => {
  const [hovered, setHovered] = useState(false);

  const color =
    score >= 70
      ? 'text-[#F06464]'
      : score >= 35
      ? 'text-[#E9AA45]'
      : 'text-[#36C98F]';

  const barColor =
    score >= 70
      ? 'bg-[#F06464]'
      : score >= 35
      ? 'bg-[#E9AA45]'
      : 'bg-[#36C98F]';

  return (
    <div
      className="relative inline-flex items-center gap-2.5"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      <span className={`font-mono text-xs font-semibold tabular-nums ${color}`}>
        {score.toFixed(1)}
      </span>
      {showBar && (
        <div className="w-16 h-1.5 rounded-full bg-[#1B222B] overflow-hidden border border-[#27313B]">
          <div className={`h-full ${barColor} transition-all duration-150`} style={{ width: `${Math.min(score, 100)}%` }} />
        </div>
      )}

      {hovered && breakdown && (
        <div className="absolute left-0 top-full mt-1.5 z-50 w-60 rounded-md border border-[#27313B] bg-[#151B22] p-3 shadow-2xl text-[11px] space-y-1.5">
          <div className="font-semibold text-[#E8EDF2] border-b border-[#27313B] pb-1">
            Risk Score Breakdown
          </div>
          {Object.entries(breakdown).map(([k, v]) => (
            <div key={k} className="flex justify-between text-[#929EAA]">
              <span className="capitalize">{k.replace(/_/g, ' ').replace(' signal', '')}</span>
              <span className="font-mono tabular-nums text-[#E8EDF2]">+{Number(v).toFixed(1)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
