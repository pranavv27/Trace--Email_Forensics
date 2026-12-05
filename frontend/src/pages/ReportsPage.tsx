import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Download, FileText } from 'lucide-react';
import api from '../api/client';
import { CopyButton } from '../components/CopyButton';
import { Column, DataTable } from '../components/DataTable';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';

export const ReportsPage: React.FC = () => {
  const navigate = useNavigate();
  const { toast } = useToast();
  const [reports, setReports] = useState<any[]>([]);

  useEffect(() => {
    api.get('/forensics').then((res) => setReports(res.data)).catch(() => {});
  }, []);

  const downloadPdf = async (e: React.MouseEvent, uid: string) => {
    e.stopPropagation();
    const res = await api.get(`/forensics/${uid}/pdf`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${uid}.pdf`;
    a.click();
    window.URL.revokeObjectURL(url);
    toast(`Downloaded ${uid}.pdf`, 'success');
  };

  const columns: Column<any>[] = [
    {
      key: 'uid',
      header: 'Investigation ID',
      sortValue: (r) => r.investigation_uid,
      render: (r) => <span className="font-mono font-semibold text-[#4C9AFF]">{r.investigation_uid}</span>,
    },
    {
      key: 'summary',
      header: 'Summary',
      render: (r) => <div className="max-w-md truncate text-[#E8EDF2]">{r.summary}</div>,
    },
    {
      key: 'hash',
      header: 'Bundle SHA-256',
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA] flex items-center gap-1.5">
          {r.evidence_bundle_sha256.slice(0, 16)}...
          <CopyButton value={r.evidence_bundle_sha256} label="Bundle SHA-256" />
        </span>
      ),
    },
    {
      key: 'created',
      header: 'Generated',
      sortValue: (r) => r.created_at,
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA] tabular-nums">
          {new Date(r.created_at).toLocaleString()}
        </span>
      ),
    },
    {
      key: 'action',
      header: 'Export',
      render: (r) => (
        <button
          onClick={(e) => downloadPdf(e, r.investigation_uid)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#27313B] bg-[#101419] hover:bg-[#1B222B] text-xs text-[#E8EDF2]"
        >
          <Download className="w-3 h-3 text-[#4C9AFF]" /> PDF
        </button>
      ),
    },
  ];

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">Investigation Reports</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          Downloadable PDF forensic reports with SHA-256 evidence hashes and technical findings.
        </p>
      </div>

      <DataTable
        data={reports}
        columns={columns}
        searchPlaceholder="Search investigation ID or summary..."
        searchFilter={(r, q) =>
          r.investigation_uid.toLowerCase().includes(q) || r.summary.toLowerCase().includes(q)
        }
        onRowClick={(r) => navigate(`/forensics?uid=${encodeURIComponent(r.investigation_uid)}`)}
        emptyState={
          <EmptyState
            icon={FileText}
            title="No investigation reports yet"
            description="Scan an email to automatically generate a forensic investigation report."
          />
        }
      />
    </div>
  );
};
