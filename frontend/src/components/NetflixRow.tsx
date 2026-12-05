import React, { useRef } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';

interface NetflixRowProps {
  title: string;
  subtitle?: string;
  count?: number;
  action?: React.ReactNode;
  children: React.ReactNode;
}

export const NetflixRow: React.FC<NetflixRowProps> = ({ title, subtitle, count, action, children }) => {
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const scroll = (dir: 'left' | 'right') => {
    if (!scrollRef.current) return;
    const offset = dir === 'left' ? -560 : 560;
    scrollRef.current.scrollBy({ left: offset, behavior: 'smooth' });
  };

  return (
    <section className="space-y-3 group/row">
      <div className="flex items-end justify-between gap-4 px-1">
        <div className="flex items-baseline gap-3">
          <h2 className="text-lg sm:text-xl font-bold tracking-tight text-white">{title}</h2>
          {count !== undefined && (
            <span className="font-mono text-xs text-[#777777] tabular-nums">{count}</span>
          )}
          {subtitle && <span className="hidden sm:inline text-xs text-[#B3B3B3]">{subtitle}</span>}
        </div>
        {action}
      </div>

      <div className="relative">
        <button
          type="button"
          onClick={() => scroll('left')}
          aria-label="Scroll left"
          className="hidden md:flex items-center justify-center absolute left-0 top-0 bottom-2 w-10 z-30 bg-gradient-to-r from-[#080808] via-[#080808]/80 to-transparent text-white opacity-0 group-hover/row:opacity-100 transition-opacity"
        >
          <ChevronLeft className="w-6 h-6" />
        </button>

        <div
          ref={scrollRef}
          className="flex gap-3.5 overflow-x-auto no-scrollbar py-2 px-1 scroll-smooth"
        >
          {children}
        </div>

        <button
          type="button"
          onClick={() => scroll('right')}
          aria-label="Scroll right"
          className="hidden md:flex items-center justify-center absolute right-0 top-0 bottom-2 w-10 z-30 bg-gradient-to-l from-[#080808] via-[#080808]/80 to-transparent text-white opacity-0 group-hover/row:opacity-100 transition-opacity"
        >
          <ChevronRight className="w-6 h-6" />
        </button>
      </div>
    </section>
  );
};
