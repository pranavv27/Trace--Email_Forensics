import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FileSearch,
  FlaskConical,
  Globe,
  Link2,
  Mail,
  Play,
  Plus,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import api from '../api/client';
import { NetflixCard } from '../components/NetflixCard';
import { NetflixRow } from '../components/NetflixRow';
import { useToast } from '../components/Toast';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();
  const { toast } = useToast();

  const [overview, setOverview] = useState<any | null>(null);
  const [emails, setEmails] = useState<any[]>([]);
  const [urls, setUrls] = useState<any[]>([]);
  const [geos, setGeos] = useState<any[]>([]);
  const [forensics, setForensics] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanModal, setScanModal] = useState(false);
  const [scanning, setScanning] = useState(false);

  const loadAll = () => {
    setLoading(true);
    Promise.all([
      api.get('/dashboard/overview'),
      api.get('/emails'),
      api.get('/urls'),
      api.get('/geolocation'),
      api.get('/forensics'),
    ])
      .then(([ov, em, ur, ge, fo]) => {
        setOverview(ov.data);
        setEmails(em.data || []);
        setUrls(ur.data || []);
        setGeos(ge.data || []);
        setForensics(fo.data || []);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleUploadEml = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setScanning(true);
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await api.post('/emails/scan-upload', fd);
      toast(`Scanned ${file.name}: ${res.data.category} (${res.data.risk_score}/100)`, 'success');
      setScanModal(false);
      loadAll();
    } catch (err: any) {
      toast(err.response?.data?.detail || 'Scan failed', 'error');
    } finally {
      setScanning(false);
      e.target.value = '';
    }
  };

  const scanFixture = async (name: string) => {
    setScanning(true);
    try {
      const res = await api.post(`/emails/scan-fixture/${name}?perform_network_lookups=false`);
      toast(`Loaded sample '${name}.eml': ${res.data.category} (${res.data.risk_score}/100)`, 'success');
      setScanModal(false);
      loadAll();
    } catch (err: any) {
      toast(err.response?.data?.detail || 'Fixture scan failed', 'error');
    } finally {
      setScanning(false);
    }
  };

  const totals = overview?.totals || {
    total_emails: 0,
    safe: 0,
    suspicious: 0,
    phishing: 0,
    malicious: 0,
    threats_detected: 0,
    detection_rate: 0,
  };

  const continueInvestigating = useMemo(
    () => emails.filter((e) => (e.analyst_verdict || 'unreviewed') === 'unreviewed'),
    [emails]
  );

  const criticalThreats = useMemo(
    () => emails.filter((e) => e.risk_score >= 45 || ['Phishing', 'Malicious'].includes(e.category)),
    [emails]
  );

  const campaigns = useMemo(() => {
    const map = new Map<string, { domain: string; count: number; maxRisk: number; topCategory: string; sampleId: number }>();
    for (const e of emails) {
      if (!['Suspicious', 'Phishing', 'Malicious', 'Spam'].includes(e.category)) continue;
      const dom = e.sender_domain || 'unknown-domain';
      const cur = map.get(dom);
      if (!cur) {
        map.set(dom, { domain: dom, count: 1, maxRisk: e.risk_score, topCategory: e.category, sampleId: e.id });
      } else {
        cur.count += 1;
        if (e.risk_score > cur.maxRisk) {
          cur.maxRisk = e.risk_score;
          cur.topCategory = e.category;
        }
      }
    }
    return Array.from(map.values()).sort((a, b) => b.maxRisk - a.maxRisk);
  }, [emails]);

  const dynamicSubtitle =
    totals.total_emails === 0
      ? 'No emails ingested yet. Scan an .eml file, connect Gmail/IMAP, or load a sample threat fixture to begin.'
      : `${totals.total_emails} emails analyzed · ${totals.threats_detected} active threats flagged (${totals.detection_rate}% detection rate) · ${urls.length} URLs & ${geos.length} public IPs tracked.`;

  return (
    <div className="space-y-8">
      {/* Centered Cinematic Netflix-Style Hero Section */}
      <section className="relative -mt-16 pt-32 pb-20 px-4 sm:px-6 min-h-[64vh] flex items-center justify-center overflow-hidden">
        {/* Very dim atmospheric image background */}
        <div className="pointer-events-none absolute inset-0 bg-[#080808]">
          <img
            src="/hero-bg.jpg"
            alt=""
            className="w-full h-full object-cover opacity-25 scale-105"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#080808] via-[#080808]/65 to-[#080808]/85" />
          <div
            className="absolute inset-0"
            style={{
              background:
                'radial-gradient(circle at 50% 45%, rgba(229, 9, 20, 0.14) 0%, transparent 60%)',
            }}
          />
        </div>

        <div className="relative z-10 max-w-4xl mx-auto text-center flex flex-col items-center space-y-5">
          <div className="inline-flex items-center gap-2.5 px-3.5 py-1 rounded-full bg-black/65 border border-white/15 backdrop-blur-sm">
            <span className="w-2 h-2 rounded-full bg-[#46D369] animate-pulse-crimson" />
            <span className="text-[11px] font-mono uppercase tracking-widest text-white">
              TRACE MONITORING · {overview?.system_health?.ml_engine === 'operational' ? 'OPERATIONAL' : 'HEURISTIC MODE'}
            </span>
          </div>

          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-white leading-[1.08]">
            Your Threat Intelligence Centre
          </h1>

          <p className="text-sm sm:text-base text-[#B3B3B3] max-w-2xl leading-relaxed">
            {dynamicSubtitle}
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              onClick={() => navigate('/threats')}
              className="inline-flex items-center gap-2 px-7 py-3 rounded bg-white hover:bg-white/90 text-black text-sm font-bold transition-transform active:scale-95"
            >
              <Play className="w-4 h-4 fill-black" />
              Explore Threats
            </button>

            <button
              onClick={() => setScanModal(true)}
              className="btn-netflix inline-flex items-center gap-2 px-7 py-3 rounded text-sm font-semibold"
            >
              <Plus className="w-4 h-4" />
              Scan Email
            </button>
          </div>
        </div>
      </section>

      {/* Iconic Netflix Curved Red/Blue Arc Divider */}
      <div className="relative -mt-10 h-12 overflow-hidden pointer-events-none">
        <div
          className="w-[140%] -ml-[20%] h-24 rounded-[100%] border-t-[3px] border-[#E50914]"
          style={{
            background:
              'radial-gradient(50% 65% at 50% 0%, rgba(29, 44, 115, 0.45) 0%, rgba(8, 8, 8, 0) 85%)',
          }}
        />
      </div>

      {/* Centered Horizontal Netflix Browsing Rows */}
      <div className="max-w-6xl mx-auto px-4 sm:px-6 space-y-12">
        {loading && emails.length === 0 ? (
          <div className="flex gap-4 overflow-hidden">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="w-[280px] h-48 rounded-md bg-[#141414] animate-pulse shrink-0" />
            ))}
          </div>
        ) : emails.length === 0 ? (
          <div className="rounded-md border border-white/10 bg-[#141414] p-8 text-center space-y-4">
            <h2 className="text-xl font-bold text-white">Start Your First Forensic Investigation</h2>
            <p className="text-xs text-[#B3B3B3] max-w-lg mx-auto">
              Upload any RFC 5322 <code className="text-white">.eml</code> file or load one of the built-in test
              fixtures to populate your horizontal threat intelligence rows.
            </p>
            <div className="flex flex-wrap justify-center gap-2 pt-2">
              {['phishing', 'spoofed', 'attachment', 'suspicious_url', 'legitimate'].map((f) => (
                <button
                  key={f}
                  disabled={scanning}
                  onClick={() => scanFixture(f)}
                  className="px-3.5 py-2 rounded bg-[#1D1D1D] hover:bg-[#E50914] border border-white/10 text-xs font-mono text-white transition-colors"
                >
                  Load {f}.eml
                </button>
              ))}
            </div>
          </div>
        ) : (
          <>
            {continueInvestigating.length > 0 && (
              <NetflixRow
                title="Continue Investigating"
                subtitle="Unreviewed messages awaiting analyst triage"
                count={continueInvestigating.length}
              >
                {continueInvestigating.map((e) => (
                  <NetflixCard
                    key={e.id}
                    title={e.subject}
                    subtitle={e.sender}
                    category={e.category}
                    score={e.risk_score}
                    preview={e.snippet}
                    metaLeft={`SPF:${e.spf_result} · DKIM:${e.dkim_result}`}
                    metaRight={new Date(e.received_at).toLocaleDateString()}
                    icon={Mail}
                    onClick={() => navigate(`/emails?id=${e.id}`)}
                  />
                ))}
              </NetflixRow>
            )}

            {criticalThreats.length > 0 && (
              <NetflixRow
                title="Critical Threats"
                subtitle="High-risk phishing, spoofing, and malicious payloads"
                count={criticalThreats.length}
              >
                {criticalThreats.map((e, idx) => (
                  <NetflixCard
                    key={e.id}
                    rank={idx + 1}
                    title={e.subject}
                    subtitle={e.sender}
                    category={e.category}
                    score={e.risk_score}
                    preview={e.snippet}
                    metaLeft={e.originating_ip || e.sender_domain || 'No IP'}
                    metaRight={`${e.url_count} URLs · ${e.attachment_count} files`}
                    icon={ShieldAlert}
                    onClick={() => navigate(`/emails?id=${e.id}`)}
                  />
                ))}
              </NetflixRow>
            )}

            {campaigns.length > 0 && (
              <NetflixRow
                title="Trending Threat Campaigns"
                subtitle="Sender domains with active threat detections"
                count={campaigns.length}
              >
                {campaigns.map((c) => (
                  <NetflixCard
                    key={c.domain}
                    title={`Campaign: ${c.domain}`}
                    subtitle={`${c.count} flagged email(s)`}
                    category={c.topCategory}
                    score={c.maxRisk}
                    preview={`Observed ${c.count} suspicious/malicious message(s) originating from ${c.domain}.`}
                    metaLeft="Domain Cluster"
                    metaRight="Inspect →"
                    icon={ShieldAlert}
                    onClick={() => navigate(`/emails?id=${c.sampleId}`)}
                  />
                ))}
              </NetflixRow>
            )}

            <NetflixRow
              title="Recently Scanned Emails"
              count={emails.length}
              action={
                <button onClick={() => navigate('/emails')} className="text-xs text-[#B3B3B3] hover:text-white">
                  Browse All →
                </button>
              }
            >
              {emails.map((e) => (
                <NetflixCard
                  key={e.id}
                  title={e.subject}
                  subtitle={e.sender}
                  category={e.category}
                  score={e.risk_score}
                  preview={e.snippet}
                  metaLeft={e.is_test_fixture ? 'Test Fixture' : e.source}
                  metaRight={new Date(e.received_at).toLocaleDateString()}
                  icon={Mail}
                  onClick={() => navigate(`/emails?id=${e.id}`)}
                />
              ))}
            </NetflixRow>

            {urls.length > 0 && (
              <NetflixRow
                title="URL Intelligence"
                count={urls.length}
                action={
                  <button onClick={() => navigate('/urls')} className="text-xs text-[#B3B3B3] hover:text-white">
                    Inspect URLs →
                  </button>
                }
              >
                {urls.map((u) => (
                  <NetflixCard
                    key={u.id}
                    title={u.domain || 'Invalid URL'}
                    subtitle={u.normalized_url}
                    category={u.risk_level}
                    preview={(u.risk_reasons || []).join(' · ') || 'SSRF-verified URL analysis'}
                    metaLeft={`VT: ${u.virustotal_status}`}
                    metaRight={`UH: ${u.urlhaus_status}`}
                    icon={Link2}
                    onClick={() => navigate('/urls')}
                  />
                ))}
              </NetflixRow>
            )}

            {geos.length > 0 && (
              <NetflixRow
                title="IP Intelligence"
                count={geos.length}
                action={
                  <button onClick={() => navigate('/ip-intelligence')} className="text-xs text-[#B3B3B3] hover:text-white">
                    Open Map →
                  </button>
                }
              >
                {geos.map((g) => (
                  <NetflixCard
                    key={g.id}
                    title={g.ip_address}
                    subtitle={g.ip_role}
                    category={g.data_status}
                    preview={g.country ? `${g.city ? g.city + ', ' : ''}${g.country}` : 'GeoLite2 lookup'}
                    metaLeft={g.isp_or_org || 'ISP Unavailable'}
                    metaRight={g.asn ? `AS${g.asn}` : 'ASN N/A'}
                    icon={Globe}
                    onClick={() => navigate('/ip-intelligence')}
                  />
                ))}
              </NetflixRow>
            )}

            {forensics.length > 0 && (
              <NetflixRow
                title="Your Investigation History"
                count={forensics.length}
                action={
                  <button onClick={() => navigate('/forensics')} className="text-xs text-[#B3B3B3] hover:text-white">
                    Workstation →
                  </button>
                }
              >
                {forensics.map((f) => (
                  <NetflixCard
                    key={f.investigation_uid}
                    title={f.investigation_uid}
                    subtitle="Forensic Case"
                    category={f.status}
                    preview={f.summary}
                    metaLeft={`SHA256: ${f.evidence_bundle_sha256.slice(0, 10)}...`}
                    metaRight={new Date(f.created_at).toLocaleDateString()}
                    icon={FileSearch}
                    onClick={() => navigate(`/forensics?uid=${encodeURIComponent(f.investigation_uid)}`)}
                  />
                ))}
              </NetflixRow>
            )}
          </>
        )}

        {/* Netflix-style 4-column Centered Intelligence Panels */}
        <section className="space-y-4 pt-2">
          <h2 className="text-lg sm:text-xl font-bold tracking-tight text-white">
            Forensic Intelligence Capabilities
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              {
                title: 'AI Threat Scoring',
                desc: 'Explainable ML classification separating model confidence from 0–100 risk.',
                stat: `${totals.total_emails} Scanned`,
                to: '/emails',
                icon: ShieldAlert,
              },
              {
                title: 'SSRF-Safe URL Intel',
                desc: 'DNS, WHOIS, SSL, VirusTotal & URLhaus checks with private IP blocking.',
                stat: `${urls.length} URLs`,
                to: '/urls',
                icon: Link2,
              },
              {
                title: 'GeoLite2 IP Mapping',
                desc: 'Public SMTP hop routing telemetry with relay vs. origin distinction.',
                stat: `${geos.length} IPs`,
                to: '/ip-intelligence',
                icon: Globe,
              },
              {
                title: 'SHA-256 Forensics',
                desc: 'Cryptographic evidence bundles, IOC extraction & PDF reports.',
                stat: `${forensics.length} Cases`,
                to: '/forensics',
                icon: FileSearch,
              },
            ].map((item) => (
              <div
                key={item.title}
                onClick={() => navigate(item.to)}
                className="netflix-card rounded-xl p-5 border border-white/10 cursor-pointer flex flex-col justify-between min-h-[168px]"
                style={{
                  background: 'linear-gradient(149deg, #192247 0%, #210e17 96.86%)',
                }}
              >
                <div>
                  <h3 className="text-base font-bold text-white">{item.title}</h3>
                  <p className="text-xs text-[#B3B3B3] mt-2 leading-relaxed">{item.desc}</p>
                </div>
                <div className="mt-4 flex items-center justify-between">
                  <span className="font-mono text-xs font-semibold text-white/90">{item.stat}</span>
                  <item.icon className="w-6 h-6 text-[#E50914] opacity-90" />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Scan Email Modal */}
      {scanModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-md border border-white/15 bg-[#141414] p-6 space-y-5 shadow-2xl animate-fade-up">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold text-white">Scan Email or Load Sample Fixture</h2>
              <button onClick={() => setScanModal(false)} className="text-[#B3B3B3] hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <label className="flex flex-col items-center justify-center p-6 rounded border border-dashed border-white/25 bg-[#1D1D1D] hover:border-[#E50914] cursor-pointer transition-colors">
              <Upload className="w-6 h-6 text-[#E50914] mb-2" />
              <span className="text-sm font-semibold text-white">
                {scanning ? 'Analyzing email...' : 'Upload RFC 5322 .EML File'}
              </span>
              <span className="text-xs text-[#777777] mt-1">
                Runs header parsing, ML classification, URL intel, geolocation &amp; forensics
              </span>
              <input type="file" accept=".eml,.txt" className="hidden" onChange={handleUploadEml} disabled={scanning} />
            </label>

            <div className="space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#B3B3B3]">
                <FlaskConical className="w-3.5 h-3.5 text-[#F5A623]" />
                Sample Test Fixtures (Labeled Separately)
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {[
                  { id: 'legitimate', label: 'Safe Email Demo', accent: 'hover:bg-[#46D369] hover:text-black border-[#46D369]/40 text-[#46D369]' },
                  { id: 'phishing', label: 'Phishing Demo', accent: 'hover:bg-[#E50914] border-white/10 text-white' },
                  { id: 'spoofed', label: 'Spoofed Sender', accent: 'hover:bg-[#E50914] border-white/10 text-white' },
                  { id: 'attachment', label: 'Malicious Macro', accent: 'hover:bg-[#E50914] border-white/10 text-white' },
                  { id: 'suspicious_url', label: 'Suspicious URL', accent: 'hover:bg-[#F5A623] hover:text-black border-white/10 text-white' },
                ].map((f) => (
                  <button
                    key={f.id}
                    disabled={scanning}
                    onClick={() => scanFixture(f.id)}
                    className={`px-3 py-2 rounded bg-[#1D1D1D] border text-xs font-mono transition-colors ${f.accent}`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
