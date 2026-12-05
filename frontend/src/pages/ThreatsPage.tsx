import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import api from '../api/client';
import { Column, DataTable } from '../components/DataTable';
import { EmptyState } from '../components/EmptyState';
import { RiskScore } from '../components/RiskScore';
import { ThreatBadge } from '../components/ThreatBadge';

export const ThreatsPage: React.FC = () => {
  const navigate = useNavigate();
  const [threats, setThreats] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .get('/emails')
      .then((res) => {
        const flagged = (res.data || []).filter((e: any) =>
          ['Suspicious', 'Phishing', 'Malicious', 'Spam'].includes(e.category)
        );
        setThreats(flagged);
      })
      .finally(() => setLoading(false));
  }, []);

  const columns: Column<any>[] = [
    {
      key: 'category',
      header: 'Category',
      sortValue: (r) => r.category,
      render: (r) => <ThreatBadge label={r.category} />,
    },
    {
      key: 'risk_score',
      header: 'Risk Score',
      sortValue: (r) => r.risk_score,
      render: (r) => <RiskScore score={r.risk_score} />,
    },
    {
      key: 'sender',
      header: 'Sender',
      sortValue: (r) => r.sender,
      render: (r) => <span className="font-mono text-[#E8EDF2]">{r.sender}</span>,
    },
    {
      key: 'subject',
      header: 'Subject',
      sortValue: (r) => r.subject || '',
      render: (r) => <span className="text-[#E8EDF2]">{r.subject}</span>,
    },
    {
      key: 'auth',
      header: 'Auth (SPF/DKIM/DMARC)',
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA]">
          {r.spf_result} / {r.dkim_result} / {r.dmarc_result}
        </span>
      ),
    },
    {
      key: 'verdict',
      header: 'Analyst Verdict',
      sortValue: (r) => r.analyst_verdict || 'unreviewed',
      render: (r) => <ThreatBadge label={r.analyst_verdict || 'unreviewed'} />,
    },
  ];

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">Threat Detection Queue</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          Prioritized queue of Suspicious, Phishing, Spam, and Malicious emails requiring analyst review.
        </p>
      </div>

      {loading ? (
        <div className="h-48 rounded-lg bg-[#151B22] border border-[#27313B] animate-pulse" />
      ) : (
        <DataTable
          data={threats}
          columns={columns}
          searchPlaceholder="Filter threats by sender or subject..."
          searchFilter={(r, q) =>
            r.sender.toLowerCase().includes(q) || (r.subject || '').toLowerCase().includes(q)
          }
          onRowClick={(r) => navigate(`/emails?id=${r.id}`)}
          emptyState={
            <EmptyState
              icon={ShieldAlert}
              title="No active threats detected"
              description="All scanned emails are currently classified as Safe."
            />
          }
        />
      )}
    </div>
  );
};
