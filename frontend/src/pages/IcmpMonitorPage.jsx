import React, { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
  Radio,
  Play,
  Square,
  RefreshCw,
  AlertTriangle,
  ShieldAlert,
  Activity,
  Network,
  CheckCircle2,
  Cpu,
  Zap,
  Sliders,
  ExternalLink,
  RotateCcw,
  ChevronDown,
  ChevronUp,
  Target,
  ShieldCheck,
  X
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine
} from 'recharts';
import {
  fetchIcmpStatus,
  fetchIcmpStats,
  fetchIcmpEvents,
  fetchIcmpSimulationEvents,
  fetchIcmpInterfaces,
  fetchActiveInterface,
  fetchDriverStatus,
  fetchProtectedTargets,
  updateProtectedTargets,
  startIcmpMonitor,
  stopIcmpMonitor,
  simulateIcmpTraffic,
  resetIcmpStats
} from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorMessage from '../components/ErrorMessage';
import EmptyState from '../components/EmptyState';
import { useTheme } from '../context/ThemeContext';
import { useSocRefresh } from '../context/SocRefreshContext';

export default function IcmpMonitorPage() {
  const { chartColors } = useTheme();

  const [status, setStatus] = useState(null);
  const [stats, setStats] = useState(null);
  const [realEvents, setRealEvents] = useState([]);
  const [simEvents, setSimEvents] = useState([]);
  const [activeIface, setActiveIface] = useState(null);
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('Wi-Fi');
  const [driverStatus, setDriverStatus] = useState({ available: false, message: '' });

  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState(null);
  const [driverError, setDriverError] = useState(null);
  const [successBanner, setSuccessBanner] = useState(null);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [protectedTargets, setProtectedTargets] = useState([]);
  const [newTargetInput, setNewTargetInput] = useState('');
  const [savingTargets, setSavingTargets] = useState(false);

  // Expandable sections for clean minimal layout
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showAdvancedIfaces, setShowAdvancedIfaces] = useState(false);
  const [showSimulation, setShowSimulation] = useState(false);
  const [customPktCount, setCustomPktCount] = useState(350);
  const [customTargetIp, setCustomTargetIp] = useState('127.0.0.1');

  const pollIntervalRef = useRef(null);

  const initializeMonitor = async () => {
    try {
      setLoading(true);
      setError(null);
      setDriverError(null);

      const [statusData, statsData, eventsData, simData, activeData, ifacesData, driverData, targetsData] =
        await Promise.all([
          fetchIcmpStatus().catch(() => null),
          fetchIcmpStats().catch(() => null),
          fetchIcmpEvents({ limit: 15 }).catch(() => []),
          fetchIcmpSimulationEvents({ limit: 10 }).catch(() => []),
          fetchActiveInterface().catch(() => null),
          fetchIcmpInterfaces(false).catch(() => []),
          fetchDriverStatus().catch(() => ({ available: false, message: '' })),
          fetchProtectedTargets().catch(() => null)
        ]);

      if (statusData) setStatus(statusData);
      if (statsData) setStats(statsData);
      setRealEvents(eventsData || []);
      setSimEvents(simData || []);
      if (activeData) {
        setActiveIface(activeData);
        setSelectedInterface(activeData.name || 'Wi-Fi');
      }
      setInterfaces(ifacesData || []);
      if (driverData) {
        setDriverStatus(driverData);
        if (!driverData.available) setDriverError(driverData.message);
      }
      const tList = targetsData?.protected_targets || statusData?.protected_target_ips || [];
      if (tList.length > 0) {
        setProtectedTargets(tList);
        setCustomTargetIp(tList[0]);
      }
    } catch (err) {
      setError(err.message || 'Failed to initialize ICMP monitoring');
    } finally {
      setLoading(false);
    }
  };

  const pollTelemetry = async () => {
    try {
      const [statsData, eventsData, simData] = await Promise.all([
        fetchIcmpStats(),
        fetchIcmpEvents({ limit: 15 }),
        fetchIcmpSimulationEvents({ limit: 10 })
      ]);
      if (statsData) {
        setStats(statsData);
        setStatus(statsData);
        if (statsData.protected_target_ips) setProtectedTargets(statsData.protected_target_ips);
      }
      if (eventsData) setRealEvents(eventsData);
      if (simData) setSimEvents(simData);
    } catch {
      // Ignore transient poll error
    }
  };

  useEffect(() => {
    initializeMonitor();
  }, []);

  useEffect(() => {
    if (autoRefresh) {
      pollIntervalRef.current = setInterval(pollTelemetry, 1500);
    } else if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
    }
    return () => {
      if (pollIntervalRef.current) clearInterval(pollIntervalRef.current);
    };
  }, [autoRefresh]);

  useSocRefresh(pollTelemetry);

  const handleAddTarget = async (ipToAdd) => {
    const cleanIp = (ipToAdd || newTargetInput).trim();
    if (!cleanIp) return;
    if (protectedTargets.includes(cleanIp)) {
      setNewTargetInput('');
      return;
    }
    const updated = [...protectedTargets, cleanIp];
    setSavingTargets(true);
    try {
      const res = await updateProtectedTargets(updated);
      setProtectedTargets(res.protected_targets || updated);
      setNewTargetInput('');
      setSuccessBanner(`Added protected target '${cleanIp}'.`);
      await pollTelemetry();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Invalid target IP/hostname');
    } finally {
      setSavingTargets(false);
    }
  };

  const handleRemoveTarget = async (ipToRemove) => {
    const updated = protectedTargets.filter((t) => t !== ipToRemove);
    setSavingTargets(true);
    try {
      const res = await updateProtectedTargets(updated);
      setProtectedTargets(res.protected_targets || updated);
      await pollTelemetry();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to remove target');
    } finally {
      setSavingTargets(false);
    }
  };

  const handleToggleAdvancedIfaces = async () => {
    const nextState = !showAdvancedIfaces;
    setShowAdvancedIfaces(nextState);
    try {
      const data = await fetchIcmpInterfaces(nextState);
      setInterfaces(data || []);
    } catch {
      // keep existing
    }
  };

  const handleStartReal = async () => {
    setActionLoading(true);
    setError(null);
    setDriverError(null);
    setSuccessBanner(null);
    try {
      const res = await startIcmpMonitor(selectedInterface, protectedTargets);
      setStatus(res.data);
      setSuccessBanner(`Real ICMP capture active on '${res.data.interface}'.`);
      await pollTelemetry();
    } catch (err) {
      const detail = err.response?.data?.detail || err.message;
      if (detail && detail.includes('Npcap')) setDriverError(detail);
      else setError(detail || 'Failed to start ICMP capture');
    } finally {
      setActionLoading(false);
    }
  };

  const handleStopReal = async () => {
    setActionLoading(true);
    setError(null);
    try {
      const res = await stopIcmpMonitor();
      setStatus(res.data);
      setSuccessBanner('Live ICMP monitoring stopped.');
      await pollTelemetry();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to stop monitor');
    } finally {
      setActionLoading(false);
    }
  };

  const handleReset = async () => {
    setActionLoading(true);
    try {
      await resetIcmpStats();
      setSuccessBanner('Telemetry buffers cleared.');
      await pollTelemetry();
    } catch (err) {
      setError(err.message || 'Reset failed');
    } finally {
      setActionLoading(false);
    }
  };

  const handleSimulate = async (scenario, count = null) => {
    setSimulating(true);
    setError(null);
    try {
      const effectiveTarget = customTargetIp || protectedTargets[0] || '127.0.0.1';
      const res = await simulateIcmpTraffic(scenario, {
        count,
        target_ip: effectiveTarget,
        attacker_ip: '192.168.1.185'
      });
      setSuccessBanner(
        `[SIMULATION] ${scenario.toUpperCase()} (${res.packets_generated} packets -> ${effectiveTarget}): ${res.detection_state}`
      );
      await pollTelemetry();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Simulation failed');
    } finally {
      setSimulating(false);
    }
  };

  if (loading && !status) {
    return <LoadingSpinner message="Initializing Live Network Monitor..." />;
  }

  const isRunning = status?.is_running === true;
  const detectionState = status?.detection_state || 'NORMAL';
  const history = stats?.history || [];
  const pps = status?.current_rate_pps ?? 0;
  const observed = status?.packets_observed ?? 0;
  const uniqueSources = status?.unique_sources ?? 0;
  const windowSeconds = status?.window_seconds ?? 10;
  const ifaceName = status?.interface || activeIface?.name || 'Default';
  const ifaceIp = status?.interface_ip || activeIface?.ip || '127.0.0.1';
  const isRemoteMode = status?.sensor_info?.sensor_mode === 'REMOTE_TARGET';
  const thresholds = status?.thresholds || {
    suspicious_threshold: 100,
    dos_threshold: 300,
    ddos_threshold: 500,
    unique_source_threshold: 10
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h2 className="text-xl font-bold text-white tracking-wide flex items-center gap-2">
              <Radio className="w-5 h-5 text-cyan-400" />
              Live Network Monitor
            </h2>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold border ${
                isRunning
                  ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40'
                  : 'bg-gray-800 text-slate-400 border-gray-700'
              }`}
            >
              <span className={`w-2 h-2 rounded-full ${isRunning ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
              {isRunning ? 'REAL CAPTURE ACTIVE' : 'MONITORING STOPPED'}
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Target-filtered inbound ICMP DoS/DDoS detection (RULE_06 &amp; RULE_07). Outgoing traffic is excluded.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isRunning ? (
            <button
              onClick={handleStopReal}
              disabled={actionLoading}
              className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-400 text-xs font-mono font-semibold transition"
            >
              <Square className="w-3.5 h-3.5 fill-red-400" />
              <span>{actionLoading ? 'Stopping...' : 'Stop Capture'}</span>
            </button>
          ) : (
            <button
              onClick={handleStartReal}
              disabled={actionLoading}
              className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-400 text-xs font-mono font-semibold transition"
            >
              <Play className="w-3.5 h-3.5 fill-emerald-400" />
              <span>{actionLoading ? 'Starting...' : 'Start Real Capture'}</span>
            </button>
          )}

          <button
            onClick={handleReset}
            disabled={actionLoading}
            className="p-2 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-slate-400 hover:text-white transition"
            title="Reset counters"
          >
            <RotateCcw className="w-4 h-4" />
          </button>

          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            className={`inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg border text-xs font-mono transition ${
              autoRefresh
                ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400'
                : 'bg-gray-900 border-gray-800 text-slate-400'
            }`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${autoRefresh ? 'animate-spin' : ''}`} />
            <span>{autoRefresh ? 'Live (1.5s)' : 'Paused'}</span>
          </button>
        </div>
      </div>

      {/* Notices */}
      {(driverError || status?.capture_error) && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 text-amber-300 text-xs font-mono flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <span className="font-bold">Packet Capture Notice: </span>
            <span>{status?.capture_error || driverError}</span>
            <p className="text-[11px] text-slate-400">
              Install Npcap on Windows (<a href="https://npcap.com/#download" target="_blank" rel="noreferrer" className="text-cyan-400 underline">npcap.com</a>) for real NIC sniffing, or use Local Test / Simulation below.
            </p>
          </div>
        </div>
      )}

      {error && <ErrorMessage message={error} onDismiss={() => setError(null)} />}

      {successBanner && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{successBanner}</span>
          </div>
          <button onClick={() => setSuccessBanner(null)} className="text-emerald-400 hover:text-white ml-2">×</button>
        </div>
      )}

      {/* Primary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Target className="w-3.5 h-3.5 text-cyan-400" />
            Protected Target
          </span>
          <div className="text-sm font-bold text-white font-mono mt-1.5 truncate" title={protectedTargets.join(', ')}>
            {protectedTargets.length > 0 ? protectedTargets.join(', ') : ifaceIp}
          </div>
          <span className="text-[10px] font-mono text-slate-500 mt-1 block">
            {isRemoteMode ? 'Remote Protected Target' : 'Local Host Target'}
          </span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Network className="w-3.5 h-3.5 text-cyan-400" />
            Capture Location
          </span>
          <div className="text-sm font-bold text-white font-mono mt-1.5 truncate" title={ifaceName}>
            {ifaceName}
          </div>
          <span className="text-[10px] font-mono text-cyan-400 mt-1 block">{ifaceIp}</span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            Incoming Rate
          </span>
          <div className="text-xl font-bold text-white mt-1">
            {pps} <span className="text-xs font-mono text-slate-400 font-normal">pps</span>
          </div>
          <span className="text-[10px] font-mono text-slate-500 mt-1 block">{windowSeconds}s sliding window</span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            Packets Observed
          </span>
          <div className="text-xl font-bold text-white mt-1">{observed.toLocaleString()}</div>
          <span className="text-[10px] font-mono text-slate-500 mt-1 block">
            Inbound target: {(status?.total_protected_incoming_observed ?? 0).toLocaleString()}
          </span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Radio className="w-3.5 h-3.5 text-amber-400" />
            Unique Sources
          </span>
          <div className="text-xl font-bold text-white mt-1">{uniqueSources}</div>
          <span className="text-[10px] font-mono text-slate-500 mt-1 block">
            DDoS threshold: ≥ {thresholds.unique_source_threshold}
          </span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
            Threat Status
          </span>
          <div className="text-sm font-bold font-mono mt-1.5">
            {detectionState === 'POSSIBLE_DDOS' && <span className="text-red-400">POSSIBLE DDOS</span>}
            {detectionState === 'POSSIBLE_DOS' && <span className="text-red-400">POSSIBLE DOS</span>}
            {detectionState === 'SUSPICIOUS' && <span className="text-amber-400">SUSPICIOUS</span>}
            {detectionState === 'NORMAL' && <span className="text-emerald-400">NORMAL</span>}
          </div>
          <span className="text-[10px] font-mono text-slate-500 mt-1 block">Network Availability</span>
        </div>
      </div>

      {/* Sensor Visibility Notice */}
      <div
        className={`p-4 rounded-xl border text-xs font-mono flex items-start gap-2.5 ${
          isRemoteMode
            ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
            : 'bg-cyan-500/10 border-cyan-500/30 text-cyan-200'
        }`}
      >
        {isRemoteMode ? (
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        ) : (
          <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        )}
        <div className="space-y-1">
          <span className="font-bold uppercase">
            {isRemoteMode ? 'Remote Protected-Target Monitoring Notice' : 'Local Host-Based Monitoring'}
          </span>
          <p className="text-[11px] text-slate-300 leading-relaxed">
            {status?.sensor_info?.visibility_explanation}
          </p>
        </div>
      </div>

      {/* Live Traffic Graph */}
      <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h3 className="text-sm font-bold text-white">Real Inbound ICMP Rate (pps)</h3>
          <div className="flex items-center gap-4 text-[11px] font-mono">
            <span className="text-amber-400">Suspicious: {thresholds.suspicious_threshold / windowSeconds} pps</span>
            <span className="text-red-400">DoS: {thresholds.dos_threshold / windowSeconds} pps</span>
          </div>
        </div>

        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="realIcmpRateGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop
                    offset="5%"
                    stopColor={detectionState === 'POSSIBLE_DOS' || detectionState === 'POSSIBLE_DDOS' ? '#EF4444' : '#06B6D4'}
                    stopOpacity={0.4}
                  />
                  <stop
                    offset="95%"
                    stopColor={detectionState === 'POSSIBLE_DOS' || detectionState === 'POSSIBLE_DDOS' ? '#EF4444' : '#06B6D4'}
                    stopOpacity={0.0}
                  />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke={chartColors.gridStroke} vertical={false} />
              <XAxis dataKey="time" stroke={chartColors.axisStroke} fontSize={10} tickLine={false} />
              <YAxis stroke={chartColors.axisStroke} fontSize={10} tickLine={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: chartColors.tooltipBg,
                  borderColor: chartColors.tooltipBorder,
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  color: chartColors.tooltipText,
                  fontFamily: 'monospace'
                }}
                formatter={(val) => [`${val} pps`, 'Inbound Protected Rate']}
              />
              <ReferenceLine y={thresholds.suspicious_threshold / windowSeconds} stroke="#F59E0B" strokeDasharray="4 4" />
              <ReferenceLine y={thresholds.dos_threshold / windowSeconds} stroke="#EF4444" strokeDasharray="4 4" />
              <Area
                type="monotone"
                dataKey="pps"
                stroke={detectionState === 'POSSIBLE_DOS' || detectionState === 'POSSIBLE_DDOS' ? '#EF4444' : '#06B6D4'}
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#realIcmpRateGradient)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Expandable Advanced Settings */}
      <div className="rounded-xl soc-glass border border-gray-800">
        <button
          type="button"
          onClick={() => setShowAdvanced((s) => !s)}
          className="w-full p-4 flex items-center justify-between text-xs font-mono text-slate-300 hover:text-cyan-400 transition"
        >
          <span className="flex items-center gap-2 font-semibold">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <span>Advanced Settings (Protected Targets, Interface &amp; Direction Telemetry)</span>
          </span>
          {showAdvanced ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showAdvanced && (
          <div className="p-5 pt-0 space-y-5 border-t border-gray-800/80 text-xs font-mono">
            {/* Protected Targets */}
            <div className="space-y-3 pt-4">
              <div className="text-slate-300 font-semibold">Protected Destination IPs (PROTECTED_TARGET_IPS)</div>
              <div className="flex flex-wrap gap-2">
                {protectedTargets.map((t) => (
                  <span key={t} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800">
                    <span>{t}</span>
                    <button onClick={() => handleRemoveTarget(t)} disabled={savingTargets} className="hover:text-red-400">
                      <X className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={newTargetInput}
                  onChange={(e) => setNewTargetInput(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleAddTarget()}
                  placeholder="Add IP (e.g. 192.168.1.100)"
                  className="px-3 py-1.5 rounded-lg bg-gray-900 border border-gray-800 text-white min-w-[220px]"
                />
                <button
                  type="button"
                  onClick={() => handleAddTarget()}
                  disabled={savingTargets || !newTargetInput.trim()}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-400 font-semibold disabled:opacity-50"
                >
                  Add Target
                </button>
                <button
                  type="button"
                  onClick={() => handleAddTarget(ifaceIp)}
                  disabled={savingTargets || protectedTargets.includes(ifaceIp)}
                  className="px-2.5 py-1.5 rounded bg-gray-900 border border-gray-800 text-slate-400 hover:text-cyan-400 disabled:opacity-40"
                >
                  + Host ({ifaceIp})
                </button>
                <button
                  type="button"
                  onClick={() => handleAddTarget('127.0.0.1')}
                  disabled={savingTargets || protectedTargets.includes('127.0.0.1')}
                  className="px-2.5 py-1.5 rounded bg-gray-900 border border-gray-800 text-slate-400 hover:text-cyan-400 disabled:opacity-40"
                >
                  + 127.0.0.1
                </button>
              </div>
            </div>

            {/* Interface Selection */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-gray-800/80">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Capture Adapter:</span>
                <select
                  value={selectedInterface}
                  disabled={isRunning || actionLoading}
                  onChange={(e) => setSelectedInterface(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-gray-900 border border-gray-800 text-white min-w-[200px]"
                >
                  {interfaces.map((iface) => (
                    <option key={iface.id || iface.name} value={iface.name || iface.id}>
                      {iface.name} {iface.ip ? `— ${iface.ip}` : ''}
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="button"
                onClick={handleToggleAdvancedIfaces}
                className="px-2.5 py-1.5 rounded bg-gray-900 border border-gray-800 text-slate-400 hover:text-cyan-400"
              >
                {showAdvancedIfaces ? 'Hide Virtual Adapters' : 'Show All Adapters'}
              </button>
            </div>

            {/* Directional Segregation Counts */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-gray-800/80">
              <div className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/20">
                <span className="text-[10px] text-emerald-400 block">Protected Inbound (Evaluated)</span>
                <span className="text-base font-bold text-white">{status?.total_protected_incoming_observed ?? 0}</span>
              </div>
              <div className="p-3 rounded-lg bg-sky-500/5 border border-sky-500/20">
                <span className="text-[10px] text-sky-400 block">Outgoing Egress (Excluded)</span>
                <span className="text-base font-bold text-white">{status?.total_outgoing_observed ?? 0}</span>
              </div>
              <div className="p-3 rounded-lg bg-gray-900/60 border border-gray-800">
                <span className="text-[10px] text-slate-400 block">Echo Replies (Excluded)</span>
                <span className="text-base font-bold text-white">{status?.total_replies_observed ?? 0}</span>
              </div>
              <div className="p-3 rounded-lg bg-gray-900/60 border border-gray-800">
                <span className="text-[10px] text-slate-400 block">Unrelated (Excluded)</span>
                <span className="text-base font-bold text-white">{status?.total_unrelated_observed ?? 0}</span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Expandable Local Test / Simulation (Strictly Isolated) */}
      <div className="rounded-xl soc-glass border border-dashed border-amber-500/40">
        <button
          type="button"
          onClick={() => setShowSimulation((s) => !s)}
          className="w-full p-4 flex items-center justify-between text-xs font-mono text-amber-300 hover:text-amber-200 transition"
        >
          <span className="flex items-center gap-2 font-semibold">
            <Zap className="w-4 h-4 text-amber-400" />
            <span>Local Test / Simulation (SIMULATION — NOT LIVE PACKET CAPTURE)</span>
          </span>
          {showSimulation ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showSimulation && (
          <div className="p-5 pt-0 space-y-4 border-t border-amber-500/20 text-xs font-mono">
            <p className="text-[11px] text-slate-400 pt-3">
              Injects synthetic packets into an isolated simulation pipeline to verify RULE_06 / RULE_07 and Supabase persistence without touching real capture counters.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="text-slate-400 block mb-1">Simulated Target IP</label>
                <input
                  type="text"
                  value={customTargetIp}
                  onChange={(e) => setCustomTargetIp(e.target.value)}
                  className="w-full px-3 py-1.5 rounded bg-black/40 border border-gray-700 text-white"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">DoS Packet Volume</label>
                <input
                  type="number"
                  value={customPktCount}
                  onChange={(e) => setCustomPktCount(parseInt(e.target.value, 10) || 350)}
                  min="10"
                  max="2000"
                  className="w-full px-3 py-1.5 rounded bg-black/40 border border-gray-700 text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <button
                onClick={() => handleSimulate('normal', 15)}
                disabled={simulating}
                className="p-3 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-left"
              >
                <div className="font-bold text-emerald-400">Baseline Normal (15)</div>
                <div className="text-[11px] text-slate-400 mt-0.5">State: NORMAL</div>
              </button>
              <button
                onClick={() => handleSimulate('suspicious', 120)}
                disabled={simulating}
                className="p-3 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-left"
              >
                <div className="font-bold text-amber-400">Suspicious (120)</div>
                <div className="text-[11px] text-slate-400 mt-0.5">State: SUSPICIOUS</div>
              </button>
              <button
                onClick={() => handleSimulate('dos', customPktCount)}
                disabled={simulating}
                className="p-3 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-left"
              >
                <div className="font-bold text-red-400">Simulated DoS ({customPktCount})</div>
                <div className="text-[11px] text-slate-400 mt-0.5">Triggers RULE_06</div>
              </button>
              <button
                onClick={() => handleSimulate('ddos', 600)}
                disabled={simulating}
                className="p-3 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-left"
              >
                <div className="font-bold text-red-400">Simulated DDoS (600)</div>
                <div className="text-[11px] text-slate-400 mt-0.5">Triggers RULE_07</div>
              </button>
            </div>

            {simEvents.length > 0 && (
              <div className="pt-2 space-y-1.5">
                <div className="text-[11px] text-amber-300 font-semibold">Recent Simulated Detections</div>
                {simEvents.slice(-5).map((ev, i) => (
                  <div key={ev.id || i} className="p-2 rounded bg-black/40 border border-gray-800 flex justify-between text-[11px]">
                    <span className="text-slate-200">{ev.title}</span>
                    <span className="text-amber-400">SIMULATION ({ev.packet_count} pkts)</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Recent Real Detections */}
      <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white">Recent Live ICMP Detections</h3>
          <Link to="/alerts" className="text-xs font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">
            <span>All Alerts</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </Link>
        </div>

        {realEvents.length === 0 ? (
          <EmptyState
            title="No live ICMP anomalies detected"
            description="Start real packet capture above to inspect inbound ICMP traffic to protected targets."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="border-b border-gray-800 text-slate-400 uppercase text-[10px]">
                <tr>
                  <th className="py-2.5 px-3">Time</th>
                  <th className="py-2.5 px-3">Detection</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Source</th>
                  <th className="py-2.5 px-3">Target</th>
                  <th className="py-2.5 px-3 text-right">Volume</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800/60">
                {realEvents.map((ev, idx) => (
                  <tr key={ev.id || idx} className="hover:bg-gray-800/30">
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : 'Now'}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-white">{ev.title}</td>
                    <td className="py-2.5 px-3"><SeverityBadge severity={ev.severity || 'HIGH'} /></td>
                    <td className="py-2.5 px-3 text-cyan-400">{ev.source_ip || 'N/A'}</td>
                    <td className="py-2.5 px-3 text-slate-300">{ev.destination_ip || 'N/A'}</td>
                    <td className="py-2.5 px-3 text-right text-white font-bold">{ev.packet_count ?? 0} pkts</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
