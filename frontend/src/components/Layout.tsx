import React, { useEffect, useState } from 'react';
import { TopNavbar } from './TopNavbar';

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  return (
    <div className="min-h-screen bg-[#080808] text-white">
      <TopNavbar scrolled={scrolled} />
      <main className="pt-16 pb-12">{children}</main>
    </div>
  );
};
