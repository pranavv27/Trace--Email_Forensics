import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Link2, Search, ShieldAlert } from 'lucide-react';
import api from '../api/client';
import { CopyButton } from '../components/CopyButton';
import { Column, DataTable } from '../components/DataTable';
import { EmptyState } from '../components/EmptyState';
import { ThreatBadge } from '../components/ThreatBadge';
import { useToast } from '../components/Toast';

export const UrlsPage: React.FC = () => {
  const { toast } = useToast();
  const [urls, setUrls] = useState<any[]>([]);
  const [inspectUrl, setInspectUrl] = useState('');
  const [inspectResult, setInspectResult] = useState<any | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [showTech, setShowTech] = useState(false);
  const [expandedRow, setExpandedRow] = useState<any | null>(null);

  useEffect(() => {
    api.get('/urls').then((res) => setUrls(res.data)).catch(() => {});
  }, []);

  const handleInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inspectUrl.trim()) return;
    setInspecting(true);
    try {
      const res = await api.post('/urls/inspect', { url: inspectUrl.trim() });
      setInspectResult(res.data);
      setShowTech(true);
    } catch {
      toast('URL inspection failed', 'error');
    } finally {
      setInspecting(false);
    }
  };

  const columns: Column<any>[] = [
    {
      key: 'domain',
      header: 'Domain & URL',
      sortValue: (r) => r.domain || '',
      render: (r) => (
        <div className="max-w-xs">
          <div className="font-mono font-semibold text-[#E8EDF2] flex items-center gap-1.5">
            <span className="truncate">{r.domain || 'Invalid'}</span>
            {r.domain && <CopyButton value={r.domain} label="domain" />}
          </div>
          <div className="font-mono text-[11px] text-[#929EAA] truncate" title={r.normalized_url}>
            {r.normalized_url}
          </div>
          {r.is_blocked_ssrf && (
            <span className="inline-flex items-center gap-1 text-[10px] text-[#F06464] mt-0.5">
              <ShieldAlert className="w-3 h-3" /> SSRF Blocked
            </span>
          )}
        </div>
      ),
    },
    {
      key: 'resolved_ip',
      header: 'Resolved IP',
      sortValue: (r) => r.resolved_ip || '',
      render: (r) => (
        <span className="font-mono text-[#50C7D8] flex items-center gap-1">
          {r.resolved_ip || 'N/A'}
          {r.resolved_ip && <CopyButton value={r.resolved_ip} label="IP" />}
        </span>
      ),
    },
    {
      key: 'vt',
      header: 'VirusTotal',
      sortValue: (r) => r.virustotal_status,
      render: (r) => <ThreatBadge label={r.virustotal_status} />,
    },
    {
      key: 'uh',
      header: 'URLhaus',
      sortValue: (r) => r.urlhaus_status,
      render: (r) => <ThreatBadge label={r.urlhaus_status} />,
    },
    {
      key: 'age',
      header: 'Domain Age',
      sortValue: (r) => r.domain_age_days ?? -1,
      render: (r) => (
        <span className="font-mono tabular-nums text-[#929EAA]">
          {r.domain_age_days !== null ? `${r.domain_age_days}d` : 'Unavailable'}
        </span>
      ),
    },
    {
      key: 'risk',
      header: 'Threat Level',
      sortValue: (r) => r.risk_level,
      render: (r) => <ThreatBadge label={r.risk_level} />,
    },
  ];

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">URL Investigation</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          SSRF-protected URL analysis, DNS/WHOIS/SSL inspection, VirusTotal & URLhaus reputation.
        </p>
      </div>

      {/* Search & Analyze Bar */}
      <form onSubmit={handleInspect} className="flex flex-wrap gap-2">
        <div className="relative flex-1 min-w-[260px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-[#929EAA]" />
          <input
            type="text"
            value={inspectUrl}
            onChange={(e) => setInspectUrl(e.target.value)}
            placeholder="Enter URL to inspect safely (never opened in browser)..."
            className="w-full pl-9 pr-3 py-2 rounded border border-[#27313B] bg-[#151B22] text-xs font-mono text-[#E8EDF2] focus:outline-none focus:border-[#4C9AFF]"
          />
        </div>
        <button
          type="submit"
          disabled={inspecting}
          className="btn-netflix px-4 py-2 rounded text-xs font-semibold disabled:opacity-50"
        >
          {inspecting ? 'Analyzing...' : 'Analyze URL'}
        </button>
      </form>

      {/* Active Inspection Result */}
      {inspectResult && (
        <div className="rounded-lg border border-[#4C9AFF]/40 bg-[#151B22] p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono font-semibold text-[#50C7D8] break-all">{inspectResult.normalized_url}</div>
            <ThreatBadge label={inspectResult.risk_level} />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px]">
            <div className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <div className="text-[#929EAA]">Domain</div>
              <div className="font-mono text-[#E8EDF2] mt-0.5 truncate">{inspectResult.domain || 'N/A'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <div className="text-[#929EAA]">Resolved IP</div>
              <div className="font-mono text-[#50C7D8] mt-0.5">{inspectResult.resolved_ip || 'N/A'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <div className="text-[#929EAA]">VirusTotal</div>
              <div className="mt-0.5"><ThreatBadge label={inspectResult.virustotal_status} /></div>
            </div>
            <div className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B]">
              <div className="text-[#929EAA]">URLhaus</div>
              <div className="mt-0.5"><ThreatBadge label={inspectResult.urlhaus_status} /></div>
            </div>
          </div>

          {inspectResult.risk_reasons?.length > 0 && (
            <div className="text-[#929EAA]">Assessment: {inspectResult.risk_reasons.join(' · ')}</div>
          )}

          <button
            type="button"
            onClick={() => setShowTech((s) => !s)}
            className="inline-flex items-center gap-1 text-[#4C9AFF] hover:underline font-medium"
          >
            {showTech ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            Expand Technical Details (DNS / WHOIS / SSL)
          </button>

          {showTech && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-[#27313B]">
              <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(inspectResult.dns_records, null, 2)}
              </pre>
              <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(inspectResult.whois_info, null, 2)}
              </pre>
              <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(inspectResult.ssl_info, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* History Table */}
      <DataTable
        data={urls}
        columns={columns}
        searchPlaceholder="Search extracted URLs or domains..."
        searchFilter={(r, q) =>
          (r.domain || '').toLowerCase().includes(q) || r.normalized_url.toLowerCase().includes(q)
        }
        onRowClick={(r) => setExpandedRow(expandedRow?.id === r.id ? null : r)}
        emptyState={
          <EmptyState
            icon={Link2}
            title="No URLs investigated yet"
            description="Scan an email with links or use the Analyze URL bar above."
          />
        }
      />

      {expandedRow && (
        <div className="rounded-lg border border-[#27313B] bg-[#151B22] p-4 text-xs space-y-2">
          <div className="flex justify-between items-center">
            <span className="font-mono font-semibold text-[#E8EDF2]">Technical Record: {expandedRow.domain}</span>
            <button onClick={() => setExpandedRow(null)} className="text-[#929EAA] hover:text-[#E8EDF2]">
              Close
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
              {JSON.stringify(expandedRow.dns_records, null, 2)}
            </pre>
            <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
              {JSON.stringify(expandedRow.whois_info, null, 2)}
            </pre>
            <pre className="p-2.5 rounded bg-[#0B0E11] border border-[#27313B] font-mono text-[11px] overflow-x-auto">
              {JSON.stringify(expandedRow.ssl_info, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
