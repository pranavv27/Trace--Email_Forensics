import React, { useEffect, useState } from 'react';
import { MailPlus, RefreshCw, Trash2 } from 'lucide-react';
import api from '../api/client';
import { ThreatBadge } from '../components/ThreatBadge';
import { useToast } from '../components/Toast';

export const SettingsPage: React.FC = () => {
  const { toast } = useToast();
  const [accounts, setAccounts] = useState<any[]>([]);
  const [status, setStatus] = useState<any | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [syncingId, setSyncingId] = useState<number | null>(null);

  const [imapForm, setImapForm] = useState({
    email_address: '',
    imap_host: '',
    imap_port: 993,
    imap_use_ssl: true,
    username: '',
    password: '',
  });

  const loadAll = () => {
    api.get('/accounts').then((r) => setAccounts(r.data)).catch(() => {});
    api.get('/settings/status').then((r) => setStatus(r.data)).catch(() => {});
  };

  useEffect(() => {
    loadAll();
  }, []);

  const connectGmail = async () => {
    const res = await api.get('/accounts/gmail/auth-url');
    if (!res.data.configured) {
      toast(res.data.message, 'info');
      return;
    }
    window.location.href = res.data.auth_url;
  };

  const connectImap = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/accounts/imap', imapForm);
      toast('IMAP account connected with encrypted credentials', 'success');
      setImapForm({ email_address: '', imap_host: '', imap_port: 993, imap_use_ssl: true, username: '', password: '' });
      loadAll();
    } catch (err: any) {
      toast(err.response?.data?.detail || 'IMAP connection failed', 'error');
    }
  };

  const syncAccount = async (id: number) => {
    setSyncingId(id);
    try {
      const res = await api.post(`/accounts/${id}/sync`);
      toast(res.data.message, 'success');
      loadAll();
    } catch (err: any) {
      toast(err.response?.data?.detail || 'Sync failed', 'error');
    } finally {
      setSyncingId(null);
    }
  };

  const disconnectAccount = async (id: number) => {
    await api.delete(`/accounts/${id}`);
    setConfirmDeleteId(null);
    toast('Account disconnected and stored credentials wiped', 'success');
    loadAll();
  };

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-6">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">Settings &amp; Integrations</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          Configure read-only Gmail OAuth 2.0, IMAP ingestion, external threat feeds, and ML telemetry.
        </p>
      </div>

      {/* Platform Module Status */}
      {status && (
        <div className="rounded-lg border border-[#27313B] bg-[#151B22] p-5 space-y-3">
          <h2 className="text-[15px] font-semibold text-[#E8EDF2]">Integration & Engine Status</h2>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs">
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">Gmail OAuth 2.0</span>
              <ThreatBadge label={status.gmail_oauth_configured ? 'operational' : 'unavailable'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">VirusTotal API</span>
              <ThreatBadge label={status.virustotal_configured ? 'operational' : 'unavailable'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">GeoLite2 City DB</span>
              <ThreatBadge label={status.geoip_city_configured ? 'operational' : 'unavailable'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">GeoLite2 ASN DB</span>
              <ThreatBadge label={status.geoip_asn_configured ? 'operational' : 'unavailable'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">Scikit-Learn ML</span>
              <ThreatBadge label={status.ml_model_trained ? 'operational' : 'unavailable'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <span className="text-[#929EAA]">DistilBERT Mode</span>
              <ThreatBadge label={status.distilbert_enabled ? 'operational' : 'unavailable'} />
            </div>
          </div>

          {status.ml_metrics && (
            <div className="text-xs text-[#929EAA] pt-2 border-t border-[#27313B] font-mono">
              {status.ml_metrics.model_type} · n={status.ml_metrics.dataset_size} · {status.ml_metrics.cv_folds}-fold CV ·
              Accuracy {(status.ml_metrics.classification_report.accuracy * 100).toFixed(1)}% · Macro F1{' '}
              {(status.ml_metrics.classification_report['macro avg']['f1-score'] * 100).toFixed(1)}%
            </div>
          )}
        </div>
      )}

      {/* Email Ingestion Accounts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-lg border border-[#27313B] bg-[#151B22] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-[15px] font-semibold text-[#E8EDF2]">Connected Mailboxes</h2>
            <button
              onClick={connectGmail}
              className="btn-netflix inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded text-xs font-semibold"
            >
              <MailPlus className="w-3.5 h-3.5" /> Connect Gmail (Read-Only)
            </button>
          </div>

          {accounts.length === 0 ? (
            <div className="text-xs text-[#929EAA] py-6 text-center">No email accounts connected yet.</div>
          ) : (
            <div className="space-y-2.5">
              {accounts.map((a) => (
                <div
                  key={a.id}
                  className="p-3 rounded border border-[#27313B] bg-[#0B0E11] text-xs flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-[#E8EDF2] truncate">{a.email_address}</div>
                    <div className="flex items-center gap-2 mt-1">
                      <span className="text-[10px] uppercase font-mono text-[#929EAA]">{a.provider}</span>
                      <ThreatBadge label={a.status} />
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => syncAccount(a.id)}
                      disabled={syncingId === a.id}
                      className="p-1.5 rounded border border-[#27313B] hover:bg-[#1B222B] text-[#E8EDF2]"
                      title="Sync Now"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${syncingId === a.id ? 'animate-spin' : ''}`} />
                    </button>
                    <button
                      onClick={() => setConfirmDeleteId(a.id)}
                      className="p-1.5 rounded border border-[#F06464]/30 text-[#F06464] hover:bg-[#F06464]/10"
                      title="Disconnect"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <form
          onSubmit={connectImap}
          className="rounded-lg border border-[#27313B] bg-[#151B22] p-5 space-y-3"
        >
          <h2 className="text-[15px] font-semibold text-[#E8EDF2]">Connect IMAP Mailbox</h2>
          <p className="text-[11px] text-[#929EAA]">
            Credentials are encrypted at rest using Fernet symmetric encryption.
          </p>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <input
              type="email"
              required
              placeholder="Email address"
              value={imapForm.email_address}
              onChange={(e) => setImapForm({ ...imapForm, email_address: e.target.value })}
              className="col-span-2 px-3 py-2 rounded border border-[#27313B] bg-[#0B0E11] text-[#E8EDF2]"
            />
            <input
              type="text"
              required
              placeholder="IMAP Host (e.g. imap.gmail.com)"
              value={imapForm.imap_host}
              onChange={(e) => setImapForm({ ...imapForm, imap_host: e.target.value })}
              className="px-3 py-2 rounded border border-[#27313B] bg-[#0B0E11] text-[#E8EDF2]"
            />
            <input
              type="number"
              required
              value={imapForm.imap_port}
              onChange={(e) => setImapForm({ ...imapForm, imap_port: Number(e.target.value) })}
              className="px-3 py-2 rounded border border-[#27313B] bg-[#0B0E11] text-[#E8EDF2] font-mono"
            />
            <input
              type="text"
              required
              placeholder="Username"
              value={imapForm.username}
              onChange={(e) => setImapForm({ ...imapForm, username: e.target.value })}
              className="px-3 py-2 rounded border border-[#27313B] bg-[#0B0E11] text-[#E8EDF2]"
            />
            <input
              type="password"
              required
              placeholder="App Password"
              value={imapForm.password}
              onChange={(e) => setImapForm({ ...imapForm, password: e.target.value })}
              className="px-3 py-2 rounded border border-[#27313B] bg-[#0B0E11] text-[#E8EDF2]"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded bg-[#1B222B] hover:bg-[#27313B] border border-[#27313B] text-xs font-medium text-[#E8EDF2]"
          >
            Save Encrypted IMAP Connection
          </button>
        </form>
      </div>

      {/* Confirmation Dialog */}
      {confirmDeleteId !== null && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="max-w-sm w-full rounded-lg border border-[#27313B] bg-[#151B22] p-5 space-y-4 text-xs">
            <div className="text-sm font-semibold text-[#E8EDF2]">Disconnect Mailbox?</div>
            <p className="text-[#929EAA]">
              This will revoke synchronization and permanently wipe the encrypted credentials for this account.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setConfirmDeleteId(null)}
                className="px-3 py-1.5 rounded border border-[#27313B] text-[#E8EDF2] hover:bg-[#1B222B]"
              >
                Cancel
              </button>
              <button
                onClick={() => disconnectAccount(confirmDeleteId)}
                className="px-3 py-1.5 rounded bg-[#F06464] text-[#0B0E11] font-semibold"
              >
                Disconnect
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
