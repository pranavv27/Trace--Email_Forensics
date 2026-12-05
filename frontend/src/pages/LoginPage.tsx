import React, { useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const LoginPage: React.FC = () => {
  const { login, register } = useAuth();
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (isRegister) {
        await register(email, fullName, password);
      } else {
        await login(email, password);
      }
    } catch (err: any) {
      const detail = err.response?.data?.detail;
      if (Array.isArray(detail)) {
        setError(detail.map((d: any) => d.msg || 'Validation error').join(', '));
      } else if (typeof detail === 'string') {
        setError(detail);
      } else {
        setError('Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative min-h-screen flex flex-col justify-between bg-[#0A0A0A] text-white overflow-hidden">
      {/* Cinematic Netflix-style dim image background */}
      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <img
          src="/hero-bg.jpg"
          alt=""
          className="w-full h-full object-cover opacity-25 scale-105"
        />
        <div
          className="absolute inset-0"
          style={{
            background:
              'radial-gradient(circle at 50% 40%, rgba(229, 9, 20, 0.14) 0%, rgba(8, 8, 8, 0.88) 70%)',
          }}
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#080808] via-black/55 to-[#080808]/90" />
      </div>

      {/* Top Netflix-style Header */}
      <header className="relative z-10 px-6 sm:px-12 py-6 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded bg-[#E50914] flex items-center justify-center shadow-[0_0_20px_rgba(229,9,20,0.6)]">
            <ShieldAlert className="w-5 h-5 text-white" />
          </div>
          <div>
            <span className="font-netflix-display text-4xl leading-none tracking-[0.12em] text-[#E50914]">
              TRACE
            </span>
            <span className="hidden sm:inline-block ml-3 text-xs uppercase tracking-[0.2em] text-neutral-400">
              AI Email Forensics
            </span>
          </div>
        </div>
        <div className="text-xs font-mono text-neutral-400 hidden sm:block">
          DETECT · INVESTIGATE · UNDERSTAND
        </div>
      </header>

      {/* Centered Netflix Sign-In Card */}
      <main className="relative z-10 flex-1 flex items-center justify-center px-4 py-8">
        <div className="animate-fade-up w-full max-w-[420px] rounded-md bg-black/80 backdrop-blur-md border border-white/10 p-8 sm:p-11 shadow-[0_25px_70px_rgba(0,0,0,0.9)]">
          <h1 className="text-3xl font-bold tracking-tight text-white mb-6">
            {isRegister ? 'Create Analyst ID' : 'Sign In'}
          </h1>

          {error && (
            <div className="mb-5 p-3 rounded bg-[#E87C03]/20 border border-[#E87C03]/50 text-[#FFA00A] text-xs font-medium">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {isRegister && (
              <div>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Full Name"
                  className="w-full px-4 py-3.5 rounded bg-[#333333]/85 border border-transparent focus:border-white/30 focus:bg-[#404040] text-sm text-white placeholder-neutral-400 focus:outline-none transition-all"
                />
              </div>
            )}

            <div>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Analyst email address"
                className="w-full px-4 py-3.5 rounded bg-[#333333]/85 border border-transparent focus:border-white/30 focus:bg-[#404040] text-sm text-white placeholder-neutral-400 focus:outline-none transition-all"
              />
            </div>

            <div>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password (min 8 chars)"
                className="w-full px-4 py-3.5 rounded bg-[#333333]/85 border border-transparent focus:border-white/30 focus:bg-[#404040] text-sm text-white placeholder-neutral-400 focus:outline-none transition-all"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="btn-netflix w-full py-3.5 rounded text-sm font-semibold tracking-wide mt-2 disabled:opacity-50"
            >
              {submitting ? 'Authenticating...' : isRegister ? 'Create Account' : 'Sign In'}
            </button>
          </form>

          <div className="mt-8 text-sm text-neutral-400">
            {isRegister ? 'Already have an analyst account? ' : 'New to TRACE Forensics? '}
            <button
              type="button"
              onClick={() => {
                setIsRegister((r) => !r);
                setError('');
              }}
              className="text-white hover:underline font-semibold"
            >
              {isRegister ? 'Sign in now.' : 'Sign up now.'}
            </button>
          </div>

          <div className="mt-4 text-[11px] text-neutral-500 leading-relaxed">
            Protected by JWT authentication &amp; Fernet encrypted credential storage.
          </div>
        </div>
      </main>

      <footer className="relative z-10 px-6 sm:px-12 py-4 text-[11px] text-neutral-500 flex justify-between border-t border-white/5 bg-black/50">
        <span>TRACE Enterprise Security Operations</span>
        <span className="font-mono">v1.0 · SOC Ready</span>
      </footer>
    </div>
  );
};
