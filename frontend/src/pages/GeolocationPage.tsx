import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import L from 'leaflet';
import { Globe, Info, Search } from 'lucide-react';
import api from '../api/client';
import { CopyButton } from '../components/CopyButton';
import { Column, DataTable } from '../components/DataTable';
import { EmptyState } from '../components/EmptyState';
import { ThreatBadge } from '../components/ThreatBadge';
import { useToast } from '../components/Toast';

export const GeolocationPage: React.FC = () => {
  const navigate = useNavigate();
  const { toast } = useToast();

  const [geos, setGeos] = useState<any[]>([]);
  const [ipQuery, setIpQuery] = useState('');
  const [manualResult, setManualResult] = useState<any | null>(null);
  const [selectedGeo, setSelectedGeo] = useState<any | null>(null);

  const mapRef = useRef<HTMLDivElement | null>(null);
  const leafletMap = useRef<L.Map | null>(null);

  useEffect(() => {
    api.get('/geolocation').then((res) => setGeos(res.data)).catch(() => {});
  }, []);

  useEffect(() => {
    if (!mapRef.current) return;
    if (!leafletMap.current) {
      leafletMap.current = L.map(mapRef.current).setView([20, 0], 2);
      // Dark CartoDB Dark Matter tiles for enterprise SOC aesthetic
      L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; OpenStreetMap &copy; CARTO',
      }).addTo(leafletMap.current);
    }

    const map = leafletMap.current;
    map.eachLayer((layer) => {
      if (layer instanceof L.CircleMarker) {
        map.removeLayer(layer);
      }
    });

    const points = geos.filter((g) => g.latitude !== null && g.longitude !== null);
    points.forEach((g) => {
      const color = g.ip_role === 'originating_candidate' ? '#F06464' : '#50C7D8';
      const marker = L.circleMarker([g.latitude, g.longitude], {
        radius: 7,
        color,
        fillColor: color,
        fillOpacity: 0.75,
        weight: 1.5,
      })
        .bindPopup(
          `<div style="font-size:12px;color:#0B0E11;">
            <strong>${g.ip_address}</strong> (${g.ip_role})<br/>
            ${g.city || 'Unknown City'}, ${g.country || 'Unknown Country'}<br/>
            ISP: ${g.isp_or_org || 'N/A'} ${g.asn ? `(AS${g.asn})` : ''}
          </div>`
        )
        .on('click', () => setSelectedGeo(g))
        .addTo(map);
      void marker;
    });
  }, [geos]);

  const handleIpSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ipQuery.trim()) return;
    try {
      const res = await api.get(`/geolocation/lookup/${encodeURIComponent(ipQuery.trim())}`);
      setManualResult(res.data);
    } catch {
      toast('IP lookup failed', 'error');
    }
  };

  const columns: Column<any>[] = [
    {
      key: 'ip',
      header: 'IP Address',
      sortValue: (r) => r.ip_address,
      render: (r) => (
        <span className="font-mono font-semibold text-[#50C7D8] flex items-center gap-1.5">
          {r.ip_address}
          <CopyButton value={r.ip_address} label="IP" />
        </span>
      ),
    },
    {
      key: 'role',
      header: 'Routing Role',
      sortValue: (r) => r.ip_role,
      render: (r) => <ThreatBadge label={r.ip_role} />,
    },
    {
      key: 'location',
      header: 'Approx. Location',
      sortValue: (r) => r.country || '',
      render: (r) => (
        <span className="text-[#E8EDF2]">
          {r.country ? `${r.city ? r.city + ', ' : ''}${r.country}` : 'Unavailable'}
        </span>
      ),
    },
    {
      key: 'isp',
      header: 'ISP / ASN',
      render: (r) => (
        <span className="font-mono text-[11px] text-[#929EAA]">
          {r.isp_or_org || 'Unavailable'} {r.asn ? `(AS${r.asn})` : ''}
        </span>
      ),
    },
    {
      key: 'email',
      header: 'Related Email',
      render: (r) => (
        <button
          onClick={(e) => {
            e.stopPropagation();
            navigate(`/emails?id=${r.email_id}`);
          }}
          className="text-[#4C9AFF] hover:underline font-mono text-[11px]"
        >
          Email #{r.email_id}
        </button>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortValue: (r) => r.data_status,
      render: (r) => <ThreatBadge label={r.data_status} />,
    },
  ];

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-8 pt-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight text-white">IP Intelligence</h1>
          <p className="text-xs sm:text-sm text-[#B3B3B3] mt-1">
            Public IP routing telemetry via MaxMind GeoLite2. Private & reserved IPs are excluded.
          </p>
        </div>

        <form onSubmit={handleIpSearch} className="flex gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-[#929EAA]" />
            <input
              type="text"
              value={ipQuery}
              onChange={(e) => setIpQuery(e.target.value)}
              placeholder="Lookup public IP (e.g. 8.8.8.8)..."
              className="pl-8 pr-3 py-1.5 rounded border border-[#27313B] bg-[#151B22] text-xs font-mono text-[#E8EDF2] focus:outline-none focus:border-[#4C9AFF]"
            />
          </div>
          <button
            type="submit"
            className="btn-netflix px-3.5 py-1.5 rounded text-xs font-semibold"
          >
            Lookup
          </button>
        </form>
      </div>

      <div className="p-3 rounded-lg border border-[#E9AA45]/30 bg-[#E9AA45]/10 text-xs text-[#E9AA45] flex items-start gap-2.5">
        <Info className="w-4 h-4 shrink-0 mt-0.5" />
        <span>
          Estimated geolocation reflects approximate ISP/mail-server routing only and does NOT identify
          the exact physical location of an email sender.
        </span>
      </div>

      {manualResult && (
        <div className="rounded-lg border border-[#50C7D8]/40 bg-[#151B22] p-4 text-xs space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-mono font-semibold text-[#50C7D8]">{manualResult.ip_address}</span>
            <ThreatBadge label={manualResult.data_status} />
          </div>
          <div className="text-[#E8EDF2]">
            Location: {manualResult.country ? `${manualResult.city || ''}, ${manualResult.country}` : 'Unavailable'} · ISP:{' '}
            {manualResult.isp_or_org || 'Unavailable'} {manualResult.asn ? `(AS${manualResult.asn})` : ''}
          </div>
          <div className="text-[11px] text-[#929EAA]">{manualResult.confidence_note}</div>
        </div>
      )}

      {/* Dark Map */}
      <div className="rounded-lg border border-[#27313B] overflow-hidden bg-[#0B0E11]">
        <div ref={mapRef} className="h-80 w-full" />
      </div>

      {selectedGeo && (
        <div className="rounded-lg border border-[#4C9AFF]/40 bg-[#151B22] p-3.5 text-xs flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-mono font-semibold text-[#50C7D8]">{selectedGeo.ip_address}</span> —{' '}
            {selectedGeo.city || 'Unknown'}, {selectedGeo.country || 'Unknown'} ({selectedGeo.isp_or_org || 'N/A'})
          </div>
          <button
            onClick={() => navigate(`/emails?id=${selectedGeo.email_id}`)}
            className="text-[#4C9AFF] hover:underline font-medium"
          >
            Open Email #{selectedGeo.email_id} →
          </button>
        </div>
      )}

      <DataTable
        data={geos}
        columns={columns}
        searchPlaceholder="Filter IPs, countries, or ISPs..."
        searchFilter={(r, q) =>
          r.ip_address.includes(q) ||
          (r.country || '').toLowerCase().includes(q) ||
          (r.isp_or_org || '').toLowerCase().includes(q)
        }
        onRowClick={(r) => setSelectedGeo(r)}
        emptyState={
          <EmptyState
            icon={Globe}
            title="No public IP records yet"
            description="Scan an email with public SMTP Received headers to map routing hops."
          />
        }
      />
    </div>
  );
};
