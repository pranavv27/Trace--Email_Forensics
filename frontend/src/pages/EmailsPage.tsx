import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  FileWarning,
  Mail,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import api from '../api/client';
import { CopyButton } from '../components/CopyButton';
import { NetflixCard } from '../components/NetflixCard';
import { NetflixRow } from '../components/NetflixRow';
import { RiskScore } from '../components/RiskScore';
import { ThreatBadge } from '../components/ThreatBadge';
import { useToast } from '../components/Toast';

export const EmailsPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const { toast } = useToast();

  const [emails, setEmails] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [search, setSearch] = useState(searchParams.get('q') || '');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notes, setNotes] = useState('');
  const [showRawHeaders, setShowRawHeaders] = useState(false);

  const loadEmails = () => {
    setLoading(true);
    api
      .get('/emails', { params: { q: search || undefined } })
      .then((res) => {
        setEmails(res.data || []);
        const paramId = searchParams.get('id');
        if (paramId) {
          openDetail(Number(paramId));
        }
      })
      .catch(() => toast('Failed to load emails', 'error'))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadEmails();
  }, []);

  const openDetail = async (id: number) => {
    try {
      const res = await api.get(`/emails/${id}`);
      setSelected(res.data);
      setNotes(res.data.analyst_notes || '');
      setShowRawHeaders(false);
    } catch {
      toast('Failed to open email investigation', 'error');
    }
  };

  const closeDetail = () => {
    setSelected(null);
    if (searchParams.has('id')) {
      searchParams.delete('id');
      setSearchParams(searchParams);
    }
  };

  const handleReanalyse = async (id: number) => {
    setBusy(true);
    try {
      const res = await api.post(`/emails/${id}/reanalyse?perform_network_lookups=false`);
      toast(`Reanalysed: ${res.data.category} (${res.data.risk_score}/100)`, 'success');
      if (selected?.id === id) await openDetail(id);
      loadEmails();
    } catch (err: any) {
      toast(err.response?.data?.detail || 'Reanalysis failed', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleVerdict = async (id: number, verdict: string, customNotes?: string) => {
    setBusy(true);
    try {
      await api.post(`/emails/${id}/verdict`, {
        analyst_verdict: verdict,
        analyst_notes: customNotes !== undefined ? customNotes : notes,
      });
      toast(`Marked as ${verdict.replace(/_/g, ' ')}`, 'success');
      if (selected?.id === id) await openDetail(id);
      loadEmails();
    } catch {
      toast('Failed to update verdict', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await api.post('/emails/scan-upload', fd);
      toast(`Scanned ${file.name}: ${res.data.category}`, 'success');
      loadEmails();
      openDetail(res.data.email_id);
    } catch (err: any) {
      toast(err.response?.data?.detail || 'Upload failed', 'error');
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const rows = useMemo(() => {
    const byCat = (cat: string) => emails.filter((e) => e.category.toLowerCase() === cat);
    return [
      { title: 'All Emails', items: emails },
      {
        title: 'Critical Threats',
        items: emails.filter((e) => e.risk_score >= 45 || ['Phishing', 'Malicious'].includes(e.category)),
      },
      { title: 'Phishing', items: byCat('phishing') },
      { title: 'Suspicious', items: byCat('suspicious') },
      { title: 'Safe', items: byCat('safe') },
      { title: 'Spam', items: byCat('spam') },
      { title: 'Unscanned', items: byCat('unscanned') },
    ].filter((r) => r.items.length > 0);
  }, [emails]);

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 pt-6 space-y-8">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight text-white">Email Intelligence</h1>
          <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
            Browse analyzed emails by threat category. Click any card for a full forensic breakdown.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-[#777777]" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadEmails()}
              placeholder="Search sender or subject..."
              className="pl-8 pr-3 py-2 rounded bg-[#141414] border border-white/15 text-xs text-white placeholder-[#777777] focus:outline-none focus:border-[#E50914]"
            />
          </div>

          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const res = await api.post('/emails/scan-fixture/legitimate?perform_network_lookups=false');
                toast(`Safe Email Demo scanned: ${res.data.category} (${res.data.risk_score}/100)`, 'success');
                loadEmails();
                openDetail(res.data.email_id);
              } catch {
                toast('Failed to scan safe demo', 'error');
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#46D369]/15 hover:bg-[#46D369]/25 border border-[#46D369]/40 text-[#46D369] text-xs font-semibold transition-colors"
          >
            <CheckCircle2 className="w-3.5 h-3.5" /> Safe Email Demo
          </button>

          <label className="btn-netflix inline-flex items-center gap-1.5 px-4 py-2 rounded text-xs font-semibold cursor-pointer">
            <Upload className="w-3.5 h-3.5" /> Scan .EML
            <input type="file" accept=".eml,.txt" className="hidden" onChange={handleUpload} />
          </label>
        </div>
      </div>

      {/* Horizontal Netflix Rows */}
      {loading ? (
        <div className="flex gap-4 overflow-hidden">
          {[...Array(5)].map((_, i) => (
            <div key={i} className="w-[280px] h-52 rounded-md bg-[#141414] animate-pulse shrink-0" />
          ))}
        </div>
      ) : rows.length === 0 ? (
        <div className="rounded-md border border-white/10 bg-[#141414] p-10 text-center space-y-2">
          <Mail className="w-8 h-8 text-[#777777] mx-auto" />
          <div className="text-base font-semibold text-white">No emails found</div>
          <p className="text-xs text-[#B3B3B3]">Upload an .eml file or adjust your search query.</p>
        </div>
      ) : (
        <div className="space-y-9">
          {rows.map((row) => (
            <NetflixRow key={row.title} title={row.title} count={row.items.length}>
              {row.items.map((e) => (
                <NetflixCard
                  key={`${row.title}-${e.id}`}
                  title={e.subject}
                  subtitle={e.sender}
                  category={e.category}
                  score={e.risk_score}
                  preview={e.snippet}
                  metaLeft={`SPF:${e.spf_result} · DKIM:${e.dkim_result}`}
                  metaRight={new Date(e.received_at).toLocaleDateString()}
                  icon={e.risk_score >= 45 ? ShieldAlert : Mail}
                  onClick={() => openDetail(e.id)}
                  hoverActions={
                    <>
                      <button
                        onClick={() => handleReanalyse(e.id)}
                        className="px-2 py-1 rounded bg-white/10 hover:bg-white/20 text-[10px] font-medium text-white inline-flex items-center gap-1"
                      >
                        <RefreshCw className="w-3 h-3" /> Analyse
                      </button>
                      <button
                        onClick={() => openDetail(e.id)}
                        className="px-2 py-1 rounded bg-[#E50914] hover:bg-[#F40612] text-[10px] font-semibold text-white inline-flex items-center gap-1"
                      >
                        <Eye className="w-3 h-3" /> Details
                      </button>
                      <button
                        onClick={() =>
                          handleVerdict(
                            e.id,
                            e.risk_score >= 45 ? 'confirmed_phishing' : 'confirmed_safe',
                            e.analyst_notes || ''
                          )
                        }
                        className="px-2 py-1 rounded bg-[#46D369]/20 hover:bg-[#46D369]/30 text-[10px] font-medium text-[#46D369] inline-flex items-center gap-1"
                      >
                        <CheckCircle2 className="w-3 h-3" /> Reviewed
                      </button>
                    </>
                  }
                />
              ))}
            </NetflixRow>
          ))}
        </div>
      )}

      {/* Immersive Netflix-Style Email Detail Modal */}
      {selected && (
        <div
          className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm overflow-y-auto p-3 sm:p-6 flex justify-center items-start"
          onClick={closeDetail}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-5xl rounded-lg border border-white/15 bg-[#141414] overflow-hidden shadow-[0_30px_90px_rgba(0,0,0,0.95)] my-4 animate-fade-up"
          >
            {/* Hero Header */}
            <div className="relative p-6 sm:p-8 bg-gradient-to-br from-[#2B090D] via-[#181818] to-[#141414] border-b border-white/10">
              <button
                onClick={closeDetail}
                aria-label="Close detail"
                className="absolute top-4 right-4 w-9 h-9 rounded-full bg-black/70 hover:bg-black text-white flex items-center justify-center border border-white/15"
              >
                <X className="w-5 h-5" />
              </button>

              <div className="flex flex-wrap items-center gap-2.5 mb-3">
                {selected.scan_result && <ThreatBadge label={selected.scan_result.category} />}
                <ThreatBadge label={selected.analyst_verdict || 'unreviewed'} />
                {selected.is_test_fixture && <ThreatBadge label="Test Fixture" />}
              </div>

              <h2 className="text-2xl sm:text-3xl font-extrabold text-white pr-10">{selected.subject}</h2>

              <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs font-mono text-[#B3B3B3]">
                <span className="flex items-center gap-1.5">
                  From: <strong className="text-white">{selected.sender}</strong>
                  <CopyButton value={selected.sender} label="sender" />
                </span>
                <span>To: {selected.recipient || 'N/A'}</span>
                <span>{new Date(selected.sent_at || selected.received_at).toLocaleString()}</span>
              </div>

              {/* Action Bar */}
              <div className="mt-5 flex flex-wrap items-center gap-2.5">
                <button
                  disabled={busy}
                  onClick={() => handleReanalyse(selected.id)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-white text-black hover:bg-white/90 text-xs font-bold"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                  Reanalyse Email
                </button>
                <button
                  disabled={busy}
                  onClick={() => handleVerdict(selected.id, 'confirmed_safe')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#46D369]/20 hover:bg-[#46D369]/30 border border-[#46D369]/40 text-[#46D369] text-xs font-semibold"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" /> Mark Safe
                </button>
                <button
                  disabled={busy}
                  onClick={() => handleVerdict(selected.id, 'confirmed_phishing')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#E50914]/25 hover:bg-[#E50914]/40 border border-[#E50914]/50 text-[#FF5A60] text-xs font-semibold"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> Confirm Phishing
                </button>
                <button
                  disabled={busy}
                  onClick={() => handleVerdict(selected.id, 'false_positive')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#F5A623]/20 hover:bg-[#F5A623]/30 border border-[#F5A623]/40 text-[#F5A623] text-xs font-semibold"
                >
                  <FileWarning className="w-3.5 h-3.5" /> False Positive
                </button>
              </div>
            </div>

            {/* Body Grid */}
            <div className="p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-12 gap-6">
              {/* Left Column: Preview, URLs, Attachments, Raw Headers */}
              <div className="lg:col-span-7 space-y-6">
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#777777] mb-2">
                    Email Body Preview
                  </h3>
                  <pre className="p-4 rounded bg-[#080808] border border-white/10 text-xs font-mono text-[#E5E5E5] whitespace-pre-wrap max-h-64 overflow-y-auto">
                    {selected.body_text || '(Empty body)'}
                  </pre>
                </div>

                {selected.urls?.length > 0 && (
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#777777] mb-2">
                      Extracted URLs ({selected.urls.length})
                    </h3>
                    <div className="space-y-2">
                      {selected.urls.map((u: any) => (
                        <div key={u.id} className="p-3 rounded bg-[#1D1D1D] border border-white/10 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-cyan-300 truncate">{u.normalized_url}</span>
                            <ThreatBadge label={u.risk_level} />
                          </div>
                          <div className="text-[11px] font-mono text-[#B3B3B3]">
                            Domain: {u.domain} · VT: {u.virustotal_status} · URLhaus: {u.urlhaus_status}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {selected.attachments?.length > 0 && (
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#777777] mb-2">
                      Attachments ({selected.attachments.length})
                    </h3>
                    <div className="space-y-2">
                      {selected.attachments.map((a: any) => (
                        <div key={a.id} className="p-3 rounded bg-[#1D1D1D] border border-white/10 text-xs space-y-1">
                          <div className="flex justify-between">
                            <span className="font-semibold text-white">{a.filename}</span>
                            <ThreatBadge label={a.is_executable_or_macro ? 'malicious' : 'clean'} />
                          </div>
                          <div className="font-mono text-[11px] text-[#B3B3B3] flex items-center gap-2">
                            <span className="truncate">SHA-256: {a.sha256}</span>
                            <CopyButton value={a.sha256} label="SHA-256" />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Raw Headers Toggle */}
                <div>
                  <button
                    type="button"
                    onClick={() => setShowRawHeaders((s) => !s)}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#B3B3B3] hover:text-white"
                  >
                    {showRawHeaders ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                    Raw Email Headers &amp; Technical Details ({selected.headers?.length || 0})
                  </button>
                  {showRawHeaders && (
                    <div className="mt-2 rounded bg-[#080808] border border-white/10 divide-y divide-white/5 max-h-60 overflow-y-auto">
                      {selected.headers?.map((h: any, idx: number) => (
                        <div key={idx} className="p-2 text-[11px] font-mono grid grid-cols-12 gap-2">
                          <span className="col-span-4 text-[#E50914] truncate">{h.name}</span>
                          <span className="col-span-8 text-[#B3B3B3] break-all">{h.value}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Right Column: Score, Auth, AI Explanation, Forensic Evidence & Notes */}
              <div className="lg:col-span-5 space-y-5">
                {selected.scan_result && (
                  <div className="p-4 rounded bg-[#1D1D1D] border border-white/10 space-y-3">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#B3B3B3] font-medium">Risk Score</span>
                      <RiskScore
                        score={selected.scan_result.risk_score}
                        breakdown={selected.scan_result.score_breakdown}
                      />
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#B3B3B3] font-medium">AI Model Confidence</span>
                      <span className="font-mono text-white">
                        {selected.scan_result.model_confidence !== null
                          ? `${(selected.scan_result.model_confidence * 100).toFixed(1)}%`
                          : 'Heuristic'}
                      </span>
                    </div>
                    <p className="text-xs text-[#B3B3B3] leading-relaxed">
                      {selected.scan_result.explanation_summary}
                    </p>
                    {selected.scan_result.uncertainty_note && (
                      <div className="p-2.5 rounded bg-[#F5A623]/10 border border-[#F5A623]/30 text-[11px] text-[#F5A623] flex gap-2">
                        <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                        <span>{selected.scan_result.uncertainty_note}</span>
                      </div>
                    )}
                  </div>
                )}

                {/* Authentication */}
                <div className="p-4 rounded bg-[#1D1D1D] border border-white/10 space-y-2.5">
                  <div className="text-xs font-semibold text-white">Authentication Records</div>
                  <div className="grid grid-cols-3 gap-2 text-center text-xs">
                    <div className="p-2 rounded bg-[#080808] border border-white/10">
                      <div className="text-[10px] text-[#777777] mb-1">SPF</div>
                      <ThreatBadge label={selected.spf_result} />
                    </div>
                    <div className="p-2 rounded bg-[#080808] border border-white/10">
                      <div className="text-[10px] text-[#777777] mb-1">DKIM</div>
                      <ThreatBadge label={selected.dkim_result} />
                    </div>
                    <div className="p-2 rounded bg-[#080808] border border-white/10">
                      <div className="text-[10px] text-[#777777] mb-1">DMARC</div>
                      <ThreatBadge label={selected.dmarc_result} />
                    </div>
                  </div>
                </div>

                {/* Why Was This Email Flagged? */}
                {selected.scan_result?.indicators?.length > 0 && (
                  <div className="p-4 rounded bg-[#1D1D1D] border border-white/10 space-y-2">
                    <div className="text-xs font-semibold text-white">Why Was This Email Flagged?</div>
                    <div className="space-y-2">
                      {selected.scan_result.indicators.map((ind: any) => (
                        <div key={ind.id} className="p-2.5 rounded bg-[#080808] border border-white/10 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-white">{ind.title}</span>
                            <ThreatBadge label={ind.severity} />
                          </div>
                          <p className="text-[11px] text-[#B3B3B3]">{ind.description}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Forensic Evidence */}
                {selected.investigation && (
                  <div className="p-4 rounded bg-[#1D1D1D] border border-white/10 text-xs space-y-1.5">
                    <div className="font-semibold text-white">Forensic Evidence</div>
                    <div className="font-mono text-[#B3B3B3]">Case: {selected.investigation.investigation_uid}</div>
                    <div className="font-mono text-[11px] text-[#777777] flex items-center gap-1.5">
                      <span className="truncate">EML SHA-256: {selected.raw_eml_sha256}</span>
                      <CopyButton value={selected.raw_eml_sha256} label="SHA-256" />
                    </div>
                  </div>
                )}

                {/* Analyst Notes */}
                <div className="p-4 rounded bg-[#1D1D1D] border border-white/10 space-y-2">
                  <div className="text-xs font-semibold text-white">Investigation Notes</div>
                  <textarea
                    rows={2}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Record analyst findings..."
                    className="w-full p-2.5 rounded bg-[#080808] border border-white/10 text-xs text-white focus:outline-none focus:border-[#E50914]"
                  />
                  <button
                    disabled={busy}
                    onClick={() => handleVerdict(selected.analyst_verdict || 'unreviewed', notes)}
                    className="w-full py-2 rounded bg-white/10 hover:bg-white/20 text-xs font-semibold text-white"
                  >
                    Save Notes to Audit Log
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
