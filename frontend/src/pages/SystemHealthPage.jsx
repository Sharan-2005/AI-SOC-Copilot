import React, { useState, useEffect } from 'react';
import {
  Server,
  Database,
  Cpu,
  RefreshCw,
  Terminal,
  Sparkles,
  Globe,
  Radio,
  Wifi,
  ChevronDown,
  ChevronUp
} from 'lucide-react';
import { checkHealth } from '../services/api';
import { useSocRefresh } from '../context/SocRefreshContext';

function StatusPill({ status }) {
  const s = (status || 'OFFLINE').toUpperCase();
  const style =
    s === 'ONLINE'
      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
      : s === 'RATE LIMITED' || s === 'DEGRADED'
      ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
      : s === 'NOT CONFIGURED'
      ? 'bg-gray-500/10 text-slate-400 border-gray-600'
      : 'bg-red-500/10 text-red-400 border-red-500/30';

  return (
    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${style}`}>
      {s}
    </span>
  );
}

export default function SystemHealthPage() {
  const [healthData, setHealthData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState(null);
  const [lastChecked, setLastChecked] = useState(null);
  const [showRaw, setShowRaw] = useState(false);

  const fetchHealth = async (liveProbe = false) => {
    if (liveProbe) setProbing(true);
    else setLoading(true);
    setError(null);
    try {
      const data = await checkHealth(liveProbe);
      setHealthData(data);
      setLastChecked(new Date().toLocaleTimeString());
    } catch (err) {
      setError(err.message || 'Failed to connect to backend server');
      setLastChecked(new Date().toLocaleTimeString());
    } finally {
      setLoading(false);
      setProbing(false);
    }
  };

  useEffect(() => {
    fetchHealth(false);
    const interval = setInterval(() => fetchHealth(false), 30000);
    return () => clearInterval(interval);
  }, []);

  useSocRefresh(() => fetchHealth(false));

  const services = healthData?.services || {};
  const frontendBackendStatus = error ? 'OFFLINE' : 'ONLINE';

  const cards = [
    {
      title: 'Frontend ↔ Backend',
      subtitle: 'Vite / REST API Link',
      icon: Wifi,
      status: frontendBackendStatus,
      detail: error ? `Unreachable: ${error}` : 'Proxy & REST API responding normally.',
      meta: `Checked: ${lastChecked || '--:--'}`
    },
    {
      title: 'FastAPI Backend',
      subtitle: 'Application Core',
      icon: Server,
      status: error ? 'OFFLINE' : services.backend?.status || 'ONLINE',
      detail: services.backend?.message || (error ? 'Server unreachable' : 'Operational'),
      meta: `Version ${healthData?.version || '1.0.0'} (${healthData?.environment || 'dev'})`
    },
    {
      title: 'Supabase PostgreSQL',
      subtitle: 'Unified Database',
      icon: Database,
      status: error ? 'OFFLINE' : services.supabase?.status || (healthData?.database?.connected ? 'ONLINE' : 'OFFLINE'),
      detail: services.supabase?.message || healthData?.database?.error || 'Checking connection...',
      meta:
        healthData?.database?.latency_ms != null
          ? `Latency: ${healthData.database.latency_ms} ms`
          : 'Latency: N/A'
    },
    {
      title: 'Google Gemini AI',
      subtitle: 'Copilot Reasoning',
      icon: Sparkles,
      status: error ? 'OFFLINE' : services.gemini?.status || 'UNKNOWN',
      detail: services.gemini?.message || 'Run live probe to verify API connectivity.',
      meta: services.gemini?.model ? `Model: ${services.gemini.model}` : 'Model: N/A'
    },
    {
      title: 'VirusTotal API',
      subtitle: 'Threat Intelligence',
      icon: Globe,
      status: error ? 'OFFLINE' : services.virustotal?.status || 'UNKNOWN',
      detail: services.virustotal?.message || 'Run live probe to verify API connectivity.',
      meta: services.virustotal?.configured ? 'API Key Configured' : 'No API Key'
    },
    {
      title: 'Detection Engine',
      subtitle: 'Deterministic Rules',
      icon: Cpu,
      status: error ? 'OFFLINE' : services.detection_engine?.status || 'ONLINE',
      detail: services.detection_engine?.message || 'Evaluates RULE_01 through RULE_07.',
      meta: `${services.detection_engine?.rules_count ?? 7} Active Rules`
    },
    {
      title: 'ICMP Live Capture',
      subtitle: 'Phase 5 Sensor',
      icon: Radio,
      status: error ? 'OFFLINE' : services.icmp_capture?.status || 'DEGRADED',
      detail: services.icmp_capture?.message || 'Packet capture status unavailable.',
      meta: services.icmp_capture?.driver_available ? 'Npcap Driver Ready' : 'Npcap Unavailable'
    }
  ];

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide">System Health</h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Live connectivity and operational readiness across all SOC subsystems.
          </p>
        </div>

        <button
          onClick={() => fetchHealth(true)}
          disabled={loading || probing}
          className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-semibold transition disabled:opacity-50 self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${probing || loading ? 'animate-spin' : ''}`} />
          <span>{probing ? 'Probing APIs...' : 'Run Live Probe'}</span>
        </button>
      </div>

      {/* Health Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.title} className="p-5 rounded-xl soc-glass border border-gray-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center space-x-2.5 min-w-0">
                  <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shrink-0">
                    <Icon className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-white truncate">{card.title}</h3>
                    <p className="text-[11px] text-slate-400 truncate">{card.subtitle}</p>
                  </div>
                </div>
                <StatusPill status={card.status} />
              </div>

              <p className="text-xs font-mono text-slate-300 leading-relaxed border-t border-gray-800/80 pt-3">
                {card.detail}
              </p>
              <div className="text-[11px] font-mono text-slate-500">{card.meta}</div>
            </div>
          );
        })}
      </div>

      {/* Collapsible Raw Telemetry */}
      <div className="p-4 rounded-xl soc-glass border border-gray-800 space-y-3">
        <button
          type="button"
          onClick={() => setShowRaw((s) => !s)}
          className="w-full flex items-center justify-between text-xs font-mono text-slate-400 hover:text-cyan-400 transition"
        >
          <span className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span>Raw Diagnostics JSON (GET /api/health)</span>
          </span>
          {showRaw ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showRaw && (
          <div className="soc-terminal-box bg-black/60 rounded-lg p-4 border border-gray-800/60 overflow-x-auto">
            <pre className="text-xs font-mono text-cyan-300 leading-relaxed">
              {error ? `ERROR: ${error}` : JSON.stringify(healthData, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
