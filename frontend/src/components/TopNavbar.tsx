import React, { useEffect, useRef, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Bell,
  ChevronDown,
  LogOut,
  Menu,
  Search,
  Settings,
  Terminal,
  X,
} from 'lucide-react';
import api from '../api/client';
import { useAuth } from '../context/AuthContext';

export const NAV_LINKS = [
  { to: '/', label: 'Overview' },
  { to: '/emails', label: 'Email Intelligence' },
  { to: '/threats', label: 'Threat Detection' },
  { to: '/urls', label: 'URL Intelligence' },
  { to: '/ip-intelligence', label: 'IP Intelligence' },
  { to: '/forensics', label: 'Digital Forensics' },
  { to: '/reports', label: 'Reports' },
];

export const TopNavbar: React.FC<{ scrolled: boolean }> = ({ scrolled }) => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);

  const [notifications, setNotifications] = useState<any[]>([]);
  const [showNotifs, setShowNotifs] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);

  useEffect(() => {
    api
      .get('/notifications')
      .then((res) => setNotifications(res.data))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (searchOpen) {
      searchInputRef.current?.focus();
    }
  }, [searchOpen]);

  const unread = notifications.filter((n) => !n.is_read).length;

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    navigate(`/emails?q=${encodeURIComponent(searchQuery.trim())}`);
    setSearchOpen(false);
  };

  const handleNotifClick = async (n: any) => {
    if (!n.is_read) {
      await api.post(`/notifications/${n.id}/read`).catch(() => {});
      setNotifications((prev) => prev.map((x) => (x.id === n.id ? { ...x, is_read: true } : x)));
    }
    setShowNotifs(false);
    if (n.event_type === 'investigation_completed' && n.resource_id) {
      navigate(`/forensics?uid=${encodeURIComponent(n.resource_id)}`);
    } else if (n.resource_id && /^\d+$/.test(n.resource_id)) {
      navigate(`/emails?id=${n.resource_id}`);
    } else {
      navigate('/threats');
    }
  };

  return (
    <header
      className={`fixed top-0 left-0 right-0 z-50 transition-all duration-300 ${
        scrolled
          ? 'bg-[#080808]/95 backdrop-blur-md border-b border-white/10 shadow-2xl'
          : 'bg-gradient-to-b from-black/90 via-black/60 to-transparent'
      }`}
    >
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-[72px] flex items-center justify-between gap-4">
        {/* Left: TRACE Logo + Horizontal Links */}
        <div className="flex items-center gap-8 min-w-0">
          <button
            onClick={() => navigate('/')}
            className="font-netflix-display text-4xl leading-none tracking-[0.12em] text-[#E50914] hover:text-[#F40612] transition-colors duration-150 shrink-0 pt-0.5"
          >
            TRACE
          </button>

          <nav className="hidden lg:flex items-center gap-6">
            {NAV_LINKS.map((link) => (
              <NavLink
                key={link.to}
                to={link.to}
                end={link.to === '/'}
                className={({ isActive }) =>
                  `relative py-1.5 text-[15px] tracking-tight transition-colors duration-150 whitespace-nowrap ${
                    isActive
                      ? 'text-white font-bold'
                      : 'text-[#B3B3B3] hover:text-white font-medium'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <span>{link.label}</span>
                    <span
                      className={`absolute left-0 right-0 -bottom-0.5 h-[2px] rounded-full bg-[#E50914] transition-transform duration-200 origin-left ${
                        isActive ? 'scale-x-100' : 'scale-x-0'
                      }`}
                    />
                  </>
                )}
              </NavLink>
            ))}
          </nav>
        </div>

        {/* Right: Search, Notifications, Settings, Profile */}
        <div className="flex items-center gap-3 relative">
          {/* Expandable Netflix Search */}
          <form onSubmit={handleSearch} className="flex items-center">
            {searchOpen ? (
              <div className="flex items-center border border-white/40 bg-black/85 px-2.5 py-1 rounded-sm transition-all">
                <Search className="w-4 h-4 text-white mr-2 shrink-0" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onBlur={() => !searchQuery && setSearchOpen(false)}
                  placeholder="Emails, domains, IPs..."
                  className="bg-transparent text-xs text-white placeholder-[#777777] focus:outline-none w-40 sm:w-56"
                />
                {searchQuery && (
                  <button type="button" onClick={() => setSearchQuery('')} className="text-[#777777] hover:text-white">
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setSearchOpen(true)}
                aria-label="Global search"
                className="p-1.5 text-white hover:text-[#B3B3B3] transition-colors"
              >
                <Search className="w-4 h-4" />
              </button>
            )}
          </form>

          {/* Notifications */}
          <div className="relative">
            <button
              onClick={() => {
                setShowNotifs((s) => !s);
                setShowProfile(false);
              }}
              aria-label="Notifications"
              className="relative p-1.5 text-white hover:text-[#B3B3B3] transition-colors"
            >
              <Bell className="w-4 h-4" />
              {unread > 0 && (
                <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-[#E50914] text-white text-[10px] font-mono flex items-center justify-center">
                  {unread}
                </span>
              )}
            </button>

            {showNotifs && (
              <div className="absolute right-0 top-10 w-80 sm:w-96 max-h-96 overflow-y-auto rounded bg-[#141414] border border-white/15 shadow-2xl p-3 space-y-2">
                <div className="flex justify-between items-center pb-2 border-b border-white/10 text-xs">
                  <span className="font-semibold text-white">Threat Alerts</span>
                  <span className="font-mono text-[#E50914]">{unread} unread</span>
                </div>
                {notifications.length === 0 ? (
                  <div className="text-xs text-[#777777] py-6 text-center">No notifications yet.</div>
                ) : (
                  notifications.map((n) => (
                    <div
                      key={n.id}
                      onClick={() => handleNotifClick(n)}
                      className={`p-2.5 rounded border text-xs cursor-pointer transition-colors ${
                        n.is_read
                          ? 'border-white/5 bg-[#080808]/60 opacity-70 hover:opacity-100'
                          : 'border-[#E50914]/40 bg-[#E50914]/10 hover:bg-[#E50914]/15'
                      }`}
                    >
                      <div className="font-semibold text-white">{n.title}</div>
                      <div className="text-[#B3B3B3] mt-0.5 line-clamp-2">{n.message}</div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>

          {/* Settings */}
          <button
            onClick={() => navigate('/settings')}
            aria-label="Settings"
            className="hidden sm:inline-flex p-1.5 text-white hover:text-[#B3B3B3] transition-colors"
          >
            <Settings className="w-4 h-4" />
          </button>

          {/* Profile Dropdown */}
          <div className="relative">
            <button
              onClick={() => {
                setShowProfile((s) => !s);
                setShowNotifs(false);
              }}
              className="flex items-center gap-1.5 group"
            >
              <div className="w-7 h-7 rounded bg-[#E50914] flex items-center justify-center text-xs font-bold text-white">
                {user?.full_name?.charAt(0).toUpperCase() || 'A'}
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-white group-hover:rotate-180 transition-transform duration-200" />
            </button>

            {showProfile && (
              <div className="absolute right-0 top-10 w-52 rounded bg-[#141414] border border-white/15 shadow-2xl p-1.5 text-xs">
                <div className="px-2.5 py-2 border-b border-white/10 mb-1">
                  <div className="font-semibold text-white truncate">{user?.full_name}</div>
                  <div className="text-[11px] text-[#777777] truncate">{user?.email}</div>
                </div>
                <button
                  onClick={() => {
                    setShowProfile(false);
                    navigate('/activity');
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded hover:bg-white/10 text-[#B3B3B3] hover:text-white"
                >
                  <Terminal className="w-3.5 h-3.5" /> Activity Logs
                </button>
                <button
                  onClick={() => {
                    setShowProfile(false);
                    navigate('/settings');
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded hover:bg-white/10 text-[#B3B3B3] hover:text-white"
                >
                  <Settings className="w-3.5 h-3.5" /> Settings
                </button>
                <button
                  onClick={logout}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded hover:bg-[#E50914]/20 text-[#E50914]"
                >
                  <LogOut className="w-3.5 h-3.5" /> Sign Out of TRACE
                </button>
              </div>
            )}
          </div>

          {/* Mobile Menu Button */}
          <button
            onClick={() => setMobileMenu((m) => !m)}
            className="lg:hidden p-1.5 text-white"
            aria-label="Menu"
          >
            {mobileMenu ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Responsive Mobile Navigation */}
      {mobileMenu && (
        <div className="lg:hidden bg-[#080808]/95 border-b border-white/10 px-4 py-3 space-y-1">
          {NAV_LINKS.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              end={link.to === '/'}
              onClick={() => setMobileMenu(false)}
              className={({ isActive }) =>
                `block px-3 py-2 rounded text-sm ${
                  isActive ? 'bg-[#E50914]/20 text-white font-semibold' : 'text-[#B3B3B3]'
                }`
              }
            >
              {link.label}
            </NavLink>
          ))}
        </div>
      )}
    </header>
  );
};
