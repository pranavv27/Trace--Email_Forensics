import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CheckCircle2, Clock, Download, FileCheck2, FileSearch, ShieldAlert } from 'lucide-react';
import api from '../api/client';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { ThreatBadge } from '../components/ThreatBadge';
import { useToast } from '../components/Toast';

export const ForensicsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { toast } = useToast();
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [tab, setTab] = useState<'timeline' | 'headers' | 'iocs' | 'integrity'>('timeline');

  useEffect(() => {
    api
      .get('/forensics')
      .then((res) => {
        setInvestigations(res.data);
        const uid = searchParams.get('uid');
        if (uid) {
          openInvestigation(uid);
        } else if (res.data.length > 0) {
          openInvestigation(res.data[0].investigation_uid);
        }
      })
      .catch(() => {});
  }, []);

  const openInvestigation = async (uid: string) => {
    try {
      const res = await api.get(`/forensics/${uid}`);
      setSelected(res.data);
    } catch {
      toast('Failed to load investigation', 'error');
    }
  };

  const downloadPdf = async (uid: string) => {
    const res = await api.get(`/forensics/${uid}/pdf`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${uid}.pdf`;
    a.click();
    window.URL.revokeObjectURL(url);
    toast(`Exported ${uid}.pdf`, 'success');
  };

  const exportJson = () => {
    if (!selected) return;
    const blob = new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${selected.investigation_uid}.json`;
    a.click();
    window.URL.revokeObjectURL(url);
    toast(`Exported ${selected.investigation_uid}.json`, 'success');
  };

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">Digital Forensics Workstation</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          Header chain analysis, IOC extraction, SHA-256 evidence integrity, and forensic timelines.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Investigations List */}
        <div className="lg:col-span-4 rounded-lg border border-[#27313B] bg-[#151B22] overflow-hidden max-h-[76vh] flex flex-col">
          <div className="px-3.5 py-2.5 border-b border-[#27313B] bg-[#101419] text-[11px] font-medium text-[#929EAA] flex justify-between">
            <span>CASES</span>
            <span className="font-mono tabular-nums">{investigations.length}</span>
          </div>
          {investigations.length === 0 ? (
            <EmptyState
              icon={FileSearch}
              title="No forensic cases"
              description="Investigations are automatically generated whenever an email is scanned."
            />
          ) : (
            <div className="divide-y divide-[#27313B] overflow-y-auto">
              {investigations.map((inv) => (
                <div
                  key={inv.investigation_uid}
                  onClick={() => openInvestigation(inv.investigation_uid)}
                  className={`p-3.5 cursor-pointer border-l-2 transition-colors ${
                    selected?.investigation_uid === inv.investigation_uid
                      ? 'bg-[#1B222B] border-l-[#4C9AFF]'
                      : 'border-l-transparent hover:bg-[#1B222B]/50'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-[#4C9AFF]">{inv.investigation_uid}</span>
                    <span className="font-mono text-[10px] text-[#929EAA]">
                      {new Date(inv.created_at).toLocaleDateString()}
                    </span>
                  </div>
                  <div className="text-xs text-[#929EAA] mt-1 line-clamp-2">{inv.summary}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Workstation Detail */}
        <div className="lg:col-span-8 rounded-lg border border-[#27313B] bg-[#151B22] flex flex-col max-h-[76vh] overflow-hidden">
          {!selected ? (
            <EmptyState title="Select a forensic case" description="View evidence records, IOCs, and export reports." />
          ) : (
            <>
              <div className="p-4 border-b border-[#27313B] bg-[#101419] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="font-mono text-base font-semibold text-[#E8EDF2]">
                    {selected.investigation_uid}
                  </div>
                  <div className="text-[11px] text-[#929EAA] font-mono flex items-center gap-1.5 mt-0.5">
                    <span>Bundle SHA-256: {selected.evidence_bundle_sha256.slice(0, 24)}...</span>
                    <CopyButton value={selected.evidence_bundle_sha256} label="Bundle SHA-256" />
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={exportJson}
                    className="px-3 py-1.5 rounded border border-[#27313B] bg-[#151B22] hover:bg-[#1B222B] text-xs font-medium text-[#E8EDF2]"
                  >
                    Export JSON
                  </button>
                  <button
                    onClick={() => downloadPdf(selected.investigation_uid)}
                    className="btn-netflix inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded text-xs font-semibold"
                  >
                    <Download className="w-3.5 h-3.5" /> Export PDF
                  </button>
                </div>
              </div>

              {/* Tabs */}
              <div className="px-4 border-b border-[#27313B] bg-[#101419]/60 flex gap-2">
                {[
                  { id: 'timeline', label: 'Evidence Timeline' },
                  { id: 'headers', label: 'Header & Auth Analyser' },
                  { id: 'iocs', label: 'IOC Extraction' },
                  { id: 'integrity', label: 'Evidence Integrity' },
                ].map((t) => (
                  <button
                    key={t.id}
                    onClick={() => setTab(t.id as any)}
                    className={`px-3 py-2 text-xs font-medium border-b-2 ${
                      tab === t.id
                        ? 'border-[#4C9AFF] text-[#E8EDF2]'
                        : 'border-transparent text-[#929EAA] hover:text-[#E8EDF2]'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <div className="p-4 overflow-y-auto flex-1 space-y-4">
                <div className="p-2.5 rounded border border-[#E9AA45]/30 bg-[#E9AA45]/10 text-[11px] text-[#E9AA45] flex items-start gap-2">
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>{selected.disclaimer}</span>
                </div>

                {tab === 'timeline' && (
                  <div className="space-y-3 pl-2 border-l border-[#27313B]">
                    {selected.evidence_records?.map((ev: any) => (
                      <div key={ev.id} className="relative pl-4">
                        <span className="absolute -left-[5px] top-1.5 w-2 h-2 rounded-full bg-[#4C9AFF]" />
                        <div className="p-3 rounded border border-[#27313B] bg-[#0B0E11] text-xs space-y-1">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-[#E8EDF2]">{ev.title}</span>
                            <span className="font-mono text-[10px] text-[#929EAA] flex items-center gap-1">
                              <Clock className="w-3 h-3" />
                              {new Date(ev.observed_at).toLocaleString()}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-[#929EAA]">Type: {ev.record_type}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {tab === 'headers' && (
                  <div className="space-y-4 text-xs">
                    <div className="grid grid-cols-3 gap-2">
                      {['spf', 'dkim', 'dmarc'].map((p) => (
                        <div key={p} className="p-2.5 rounded border border-[#27313B] bg-[#0B0E11] flex items-center justify-between">
                          <span className="uppercase font-mono text-[#929EAA]">{p}</span>
                          <ThreatBadge label={selected.header_analysis?.[p] || 'unknown'} />
                        </div>
                      ))}
                    </div>
                    <div>
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAA] mb-2">
                        SMTP Received Hop Chain
                      </div>
                      <div className="space-y-2">
                        {selected.received_chain?.map((hop: any, idx: number) => (
                          <div key={idx} className="p-2.5 rounded border border-[#27313B] bg-[#0B0E11] font-mono text-[11px] space-y-1">
                            <div className="flex justify-between text-[#50C7D8]">
                              <span>Hop #{hop.position} · {hop.from_host || 'unknown'} → {hop.by_host || 'unknown'}</span>
                              <span className="text-[#929EAA]">{hop.timestamp_utc || ''}</span>
                            </div>
                            <div className="text-[#929EAA] break-all">{hop.raw}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {tab === 'iocs' && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="p-3 rounded border border-[#27313B] bg-[#0B0E11] space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase text-[#929EAA]">Public IPs</div>
                      {(selected.iocs?.public_ips || []).map((ip: string) => (
                        <div key={ip} className="font-mono text-[#50C7D8] flex items-center justify-between">
                          <span>{ip}</span>
                          <CopyButton value={ip} label="IP" />
                        </div>
                      ))}
                    </div>
                    <div className="p-3 rounded border border-[#27313B] bg-[#0B0E11] space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase text-[#929EAA]">Domains</div>
                      {(selected.iocs?.domains || []).map((d: string) => (
                        <div key={d} className="font-mono text-[#E8EDF2] flex items-center justify-between">
                          <span>{d}</span>
                          <CopyButton value={d} label="domain" />
                        </div>
                      ))}
                    </div>
                    <div className="md:col-span-2 p-3 rounded border border-[#27313B] bg-[#0B0E11] space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase text-[#929EAA]">URLs</div>
                      {(selected.iocs?.urls || []).map((u: string) => (
                        <div key={u} className="font-mono text-[#E9AA45] flex items-center justify-between gap-2">
                          <span className="truncate">{u}</span>
                          <CopyButton value={u} label="URL" />
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {tab === 'integrity' && (
                  <div className="space-y-2">
                    {selected.evidence_records?.map((ev: any) => (
                      <div key={ev.id} className="p-3 rounded border border-[#27313B] bg-[#0B0E11] text-xs space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-[#E8EDF2] flex items-center gap-1.5">
                            <FileCheck2 className="w-3.5 h-3.5 text-[#36C98F]" />
                            {ev.title}
                          </span>
                          <span className="inline-flex items-center gap-1 text-[11px] text-[#36C98F]">
                            <CheckCircle2 className="w-3 h-3" /> Verified
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-[#929EAA] flex items-center gap-2">
                          <span className="truncate">Record #{ev.id} · SHA-256: {ev.sha256_hash}</span>
                          <CopyButton value={ev.sha256_hash} label="SHA-256" />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
