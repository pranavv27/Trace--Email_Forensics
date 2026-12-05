import React, { useEffect, useState } from 'react';
import { Terminal } from 'lucide-react';
import api from '../api/client';
import { Column, DataTable } from '../components/DataTable';
import { EmptyState } from '../components/EmptyState';
import { ThreatBadge } from '../components/ThreatBadge';

export const ActivityLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<any[]>([]);

  useEffect(() => {
    api.get('/audit-logs').then((res) => setLogs(res.data)).catch(() => {});
  }, []);

  const columns: Column<any>[] = [
    {
      key: 'action',
      header: 'Event Action',
      sortValue: (r) => r.action,
      render: (r) => <ThreatBadge label={r.action} />,
    },
    {
      key: 'resource',
      header: 'Resource',
      sortValue: (r) => `${r.resource_type}:${r.resource_id}`,
      render: (r) => (
        <span className="font-mono text-xs text-[#50C7D8]">
          {r.resource_type} #{r.resource_id}
        </span>
      ),
    },
    {
      key: 'details',
      header: 'Details',
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA] truncate block max-w-md">
          {r.details ? JSON.stringify(r.details) : '—'}
        </span>
      ),
    },
    {
      key: 'time',
      header: 'Timestamp (UTC)',
      sortValue: (r) => r.created_at,
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA] tabular-nums">
          {new Date(r.created_at).toLocaleString()}
        </span>
      ),
    },
  ];

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white">Activity &amp; Audit Logs</h1>
        <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
          Immutable record of email scans, analyst verdicts, account connections, and forensic actions.
        </p>
      </div>

      <DataTable
        data={logs}
        columns={columns}
        searchPlaceholder="Filter logs by action or resource..."
        searchFilter={(r, q) =>
          r.action.toLowerCase().includes(q) ||
          (r.resource_id || '').toLowerCase().includes(q)
        }
        emptyState={
          <EmptyState
            icon={Terminal}
            title="No audit events recorded"
            description="User logins, email scans, and analyst actions will appear here."
          />
        }
      />
    </div>
  );
};
