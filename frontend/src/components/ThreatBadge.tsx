import React from 'react';

const BADGE_MAP: Record<string, string> = {
  safe: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  confirmed_safe: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  pass: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  clean: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  resolved: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  operational: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',
  connected: 'bg-[#46D369]/15 text-[#46D369] border-[#46D369]/35',

  suspicious: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',
  spam: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',
  medium: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',
  softfail: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',
  false_positive: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',
  warning: 'bg-[#F5A623]/15 text-[#F5A623] border-[#F5A623]/35',

  phishing: 'bg-[#E50914]/20 text-[#FF5A60] border-[#E50914]/50',
  malicious: 'bg-[#E50914]/25 text-[#FF5A60] border-[#E50914]/60',
  confirmed_phishing: 'bg-[#E50914]/25 text-[#FF5A60] border-[#E50914]/60',
  high: 'bg-[#E50914]/20 text-[#FF5A60] border-[#E50914]/50',
  critical: 'bg-[#E50914]/25 text-[#FF5A60] border-[#E50914]/60',
  fail: 'bg-[#E50914]/20 text-[#FF5A60] border-[#E50914]/50',

  originating_candidate: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  relay: 'bg-white/10 text-[#B3B3B3] border-white/15',
  low: 'bg-white/10 text-[#B3B3B3] border-white/15',
  info: 'bg-white/10 text-[#B3B3B3] border-white/15',
  fixture: 'bg-white/10 text-[#B3B3B3] border-white/20',

  unreviewed: 'bg-[#1D1D1D] text-[#B3B3B3] border-white/15',
  unavailable: 'bg-[#1D1D1D] text-[#777777] border-white/10',
  unknown: 'bg-[#1D1D1D] text-[#777777] border-white/10',
};

export const ThreatBadge: React.FC<{ label: string; className?: string }> = ({ label, className = '' }) => {
  const norm = label.toLowerCase().replace(/\s+/g, '_');
  const style = BADGE_MAP[norm] || 'bg-[#1D1D1D] text-[#B3B3B3] border-white/15';
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border tracking-tight whitespace-nowrap ${style} ${className}`}
    >
      {label.replace(/_/g, ' ')}
    </span>
  );
};
