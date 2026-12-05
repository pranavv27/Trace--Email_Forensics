import React from 'react';
import { LucideIcon, Play, ShieldAlert } from 'lucide-react';
import { ThreatBadge } from './ThreatBadge';

interface NetflixCardProps {
  title: string;
  subtitle: string;
  category: string;
  score?: number;
  rank?: number;
  metaLeft?: string;
  metaRight?: string;
  preview?: string;
  icon?: LucideIcon;
  onClick: () => void;
  hoverActions?: React.ReactNode;
}

export const NetflixCard: React.FC<NetflixCardProps> = ({
  title,
  subtitle,
  category,
  score,
  rank,
  metaLeft,
  metaRight,
  preview,
  icon: Icon = ShieldAlert,
  onClick,
  hoverActions,
}) => {
  const norm = category.toLowerCase();
  const isCritical = ['phishing', 'malicious', 'critical', 'high'].includes(norm);
  const isWarn = ['suspicious', 'spam', 'medium'].includes(norm);
  const isSafe = ['safe', 'clean', 'pass'].includes(norm);

  const headerBg = isCritical
    ? 'from-[#3D080D] via-[#1D1D1D] to-[#141414]'
    : isWarn
    ? 'from-[#362409] via-[#1D1D1D] to-[#141414]'
    : isSafe
    ? 'from-[#0B2E19] via-[#1D1D1D] to-[#141414]'
    : 'from-[#1F242D] via-[#1D1D1D] to-[#141414]';

  const accentColor = isCritical ? '#E50914' : isWarn ? '#F5A623' : isSafe ? '#46D369' : '#B3B3B3';

  return (
    <div
      onClick={onClick}
      className={`netflix-card group relative ${
        rank !== undefined ? 'ml-5' : ''
      } min-w-[245px] max-w-[245px] sm:min-w-[260px] sm:max-w-[260px] rounded-lg border border-white/10 bg-[#141414] overflow-visible cursor-pointer shrink-0 flex flex-col`}
    >
      {rank !== undefined && (
        <span
          className="pointer-events-none absolute -left-6 bottom-2 z-30 font-netflix-display text-[92px] leading-none select-none"
          style={{
            color: '#080808',
            WebkitTextStroke: '2px rgba(255,255,255,0.75)',
            textShadow: '0 6px 20px rgba(0,0,0,0.9)',
          }}
        >
          {rank}
        </span>
      )}
      {/* Distinctive Visual Thumbnail Header */}
      <div className={`relative h-28 rounded-t-lg bg-gradient-to-br ${headerBg} p-3.5 flex flex-col justify-between overflow-hidden`}>
        <div
          className="pointer-events-none absolute -right-6 -top-6 w-28 h-28 rounded-full opacity-20 blur-xl"
          style={{ backgroundColor: accentColor }}
        />
        <div className="relative z-10 flex items-center justify-between gap-2">
          <ThreatBadge label={category} />
          {score !== undefined && (
            <span
              className="font-mono text-xs font-bold tabular-nums px-2 py-0.5 rounded bg-black/60 border border-white/10"
              style={{ color: accentColor }}
            >
              {score.toFixed(0)}/100
            </span>
          )}
        </div>

        <div className="relative z-10 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Icon className="w-4 h-4 shrink-0" style={{ color: accentColor }} />
            <span className="font-mono text-[11px] text-white/90 truncate">{subtitle}</span>
          </div>
          <div className="w-7 h-7 rounded-full bg-white text-black flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity shadow-lg shrink-0">
            <Play className="w-3.5 h-3.5 fill-black ml-0.5" />
          </div>
        </div>
      </div>

      {/* Card Body */}
      <div className="p-3.5 flex-1 flex flex-col justify-between bg-[#141414] group-hover:bg-[#1D1D1D] transition-colors">
        <div>
          <h3 className="text-sm font-semibold text-white line-clamp-1 group-hover:text-white">
            {title || '(No Subject)'}
          </h3>
          {preview && (
            <p className="text-[11px] text-[#B3B3B3] line-clamp-2 mt-1 leading-relaxed">{preview}</p>
          )}
        </div>

        <div className="mt-3 pt-2.5 border-t border-white/10 flex items-center justify-between text-[11px] text-[#777777] font-mono">
          <span className="truncate">{metaLeft}</span>
          <span className="shrink-0">{metaRight}</span>
        </div>

        {hoverActions && (
          <div
            onClick={(e) => e.stopPropagation()}
            className="mt-2.5 pt-2 border-t border-white/10 flex items-center gap-1.5 flex-wrap"
          >
            {hoverActions}
          </div>
        )}
      </div>
    </div>
  );
};
