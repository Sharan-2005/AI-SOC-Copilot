import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Monitor,
  Play,
  Square,
  RefreshCw,
  FolderPlus,
  FileText,
  Trash2,
  ShieldCheck,
  AlertTriangle,
  Radio,
  ExternalLink,
  CheckCircle2,
  Cpu
} from 'lucide-react';
import {
  fetchEndpointStatus,
  startWindowsEvents,
  stopWindowsEvents,
  collectWindowsEventsNow,
  addWatchedPath,
  removeWatchedPath,
  startLogWatcher,
  stopLogWatcher,
  scanWatchedLogsNow,
  startAllEndpointMonitors,
  stopAllEndpointMonitors
} from '../services/api';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorMessage from '../components/ErrorMessage';

export default function EndpointMonitorPage() {
  const electron = typeof window !== 'undefined' ? window.electronAPI : null;
  const [data, setData] = useState(null);
  const [npcapInfo, setNpcapInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [newPath, setNewPath] = useState('');

  const loadStatus = async () => {
    try {
      setError(null);
      const res = await fetchEndpointStatus();
      setData(res);
      if (electron?.checkNpcap) {
        const np = await electron.checkNpcap().catch(() => null);
        if (np) setNpcapInfo(np);
      }
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to query endpoint status');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
    const timer = setInterval(loadStatus, 5000);
    return () => clearInterval(timer);
  }, []);

  const runAction = async (fn, msg) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      if (msg) setNotice(msg);
      await loadStatus();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Operation failed');
    } finally {
      setBusy(false);
    }
  };

  const handleBrowsePaths = async (mode) => {
    if (!electron?.selectPaths) return;
    try {
      const selected = await electron.selectPaths(mode);
      if (selected && selected.length > 0) {
        for (const p of selected) {
          await addWatchedPath(p);
        }
        setNotice(`Added ${selected.length} local path(s) to monitoring.`);
        await loadStatus();
      }
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed adding selected path');
    }
  };

  const handleAddManualPath = async (e) => {
    e.preventDefault();
    if (!newPath.trim()) return;
    await runAction(async () => {
      await addWatchedPath(newPath.trim());
      setNewPath('');
    }, 'Added path to local log monitoring.');
  };

  const handleOpenNpcapDownload = () => {
    const url = 'https://npcap.com/#download';
    if (electron?.openExternalUrl) {
      electron.openExternalUrl(url);
    } else {
      window.open(url, '_blank', 'noreferrer');
    }
  };

  if (loading && !data) {
    return <LoadingSpinner message="Inspecting local computer telemetry..." />;
  }

  const host = data?.host || {};
  const winEvt = data?.windows_events || {};
  const watcher = data?.local_log_watcher || {};
  const icmp = data?.icmp_monitor || {};
  const npcapAvailable = npcapInfo ? npcapInfo.installed : icmp.driver_available;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Monitor className="w-5 h-5 text-cyan-400" />
            Local Endpoint Monitor
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Monitors this Windows computer (Event Logs, selected local log files, and local ICMP traffic).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => runAction(startAllEndpointMonitors, 'Endpoint monitoring started.')}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-400 text-xs font-mono font-semibold"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Start All Monitoring</span>
          </button>

          <button
            onClick={() => runAction(stopAllEndpointMonitors, 'All endpoint monitors stopped.')}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-400 text-xs font-mono font-semibold"
          >
            <Square className="w-3.5 h-3.5" />
            <span>Stop All</span>
          </button>

          <button
            onClick={loadStatus}
            className="p-2 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-cyan-400"
            title="Refresh"
          >
            <RefreshCw className={`w-4 h-4 ${busy ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Scope Clarification */}
      <div className="p-3.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-xs font-mono text-cyan-200 flex items-start gap-2.5">
        <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          <strong>Scope: Local Computer Only.</strong>{' '}
          {host.scope_description || 'Inspecting local host telemetry and local network interface traffic.'}
        </span>
      </div>

      {error && <ErrorMessage message={error} onDismiss={() => setError(null)} />}

      {notice && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{notice}</span>
          </div>
          <button onClick={() => setNotice(null)} className="text-emerald-400 hover:text-white">×</button>
        </div>
      )}

      {/* Host Telemetry Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-slate-400 uppercase block text-[10px]">Computer Hostname</span>
          <div className="text-base font-bold text-white mt-1 truncate">{host.hostname || 'Unknown'}</div>
          <span className="text-[11px] text-cyan-400">{(host.local_ips || []).join(', ')}</span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-slate-400 uppercase block text-[10px]">Operating System</span>
          <div className="text-base font-bold text-white mt-1">
            {host.os_name || 'Windows'} {host.os_release || ''}
          </div>
          <span className="text-[11px] text-slate-400">{host.architecture || 'x64'}</span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-slate-400 uppercase block text-[10px]">System Load</span>
          <div className="text-base font-bold text-white mt-1 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>CPU {host.cpu_percent ?? 0}% • RAM {host.memory_percent ?? 0}%</span>
          </div>
          <span className="text-[11px] text-slate-400">{host.memory_total_gb || 0} GB Total RAM</span>
        </div>

        <div className="p-4 rounded-xl soc-glass border border-gray-800">
          <span className="text-slate-400 uppercase block text-[10px]">Npcap &amp; ICMP Capture</span>
          <div className={`text-base font-bold mt-1 ${npcapAvailable ? 'text-emerald-400' : 'text-amber-400'}`}>
            {npcapAvailable ? 'NPCAP READY' : 'NPCAP MISSING'}
          </div>
          <span className="text-[11px] text-slate-400">
            {icmp.is_running ? `Capturing (${icmp.current_rate_pps ?? 0} pps)` : 'Standby'}
          </span>
        </div>
      </div>

      {/* Npcap Guided Setup Banner if missing */}
      {!npcapAvailable && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 text-xs font-mono space-y-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 text-amber-200">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-bold">Npcap is required for live Windows packet capture</div>
                <p className="text-[11px] text-slate-300 mt-0.5">
                  Install Npcap from the official website and enable <strong>WinPcap API-compatible Mode</strong> during setup. Event logs, file monitoring, and AI tools work without Npcap.
                </p>
              </div>
            </div>
            <button
              onClick={handleOpenNpcapDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 font-semibold whitespace-nowrap self-start sm:self-auto"
            >
              <span>Download Npcap</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Windows Event Logs & Local File Watcher Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Windows Event Logs */}
        <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-4">
          <div className="flex items-center justify-between border-b border-gray-800 pb-3">
            <div>
              <h3 className="text-sm font-bold text-white">Windows Event Logs</h3>
              <p className="text-[11px] font-mono text-slate-400">
                Security, System &amp; Application channels ({winEvt.total_collected ?? 0} ingested)
              </p>
            </div>
            <div className="flex items-center gap-2">
              {winEvt.is_running ? (
                <button
                  onClick={() => runAction(stopWindowsEvents, 'Windows Event collector stopped.')}
                  disabled={busy}
                  className="px-3 py-1 rounded bg-red-500/15 text-red-400 border border-red-500/30 text-xs font-mono"
                >
                  Stop
                </button>
              ) : (
                <button
                  onClick={() => runAction(() => startWindowsEvents(), 'Windows Event collector started.')}
                  disabled={busy || !winEvt.supported}
                  className="px-3 py-1 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-xs font-mono disabled:opacity-40"
                >
                  Start
                </button>
              )}
              <button
                onClick={() => runAction(collectWindowsEventsNow, 'Windows Event Logs polled.')}
                disabled={busy || !winEvt.supported}
                className="px-3 py-1 rounded bg-gray-900 border border-gray-700 text-cyan-400 text-xs font-mono disabled:opacity-40"
              >
                Collect Now
              </button>
            </div>
          </div>

          <div className="space-y-2 text-xs font-mono">
            {Object.entries(winEvt.channels || {}).map(([ch, info]) => (
              <div key={ch} className="p-3 rounded-lg bg-black/40 border border-gray-800 flex items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-white">{ch}</div>
                  {info.last_error && (
                    <div className="text-[10px] text-amber-400 mt-0.5">{info.last_error}</div>
                  )}
                </div>
                <div className="text-right">
                  <span className={`px-2 py-0.5 rounded text-[10px] border ${
                    info.status === 'ACTIVE'
                      ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                      : info.status === 'PERMISSION_REQUIRED'
                      ? 'bg-amber-500/15 text-amber-400 border-amber-500/30'
                      : 'bg-gray-800 text-slate-400 border-gray-700'
                  }`}>
                    {info.status}
                  </span>
                  <div className="text-[10px] text-slate-400 mt-1">{info.collected} events</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Local Log Files & Directories Watcher */}
        <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-4">
          <div className="flex items-center justify-between border-b border-gray-800 pb-3">
            <div>
              <h3 className="text-sm font-bold text-white">Local Log File &amp; Folder Monitor</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {watcher.files_tracked ?? 0} file(s) tracked • {watcher.total_events_ingested ?? 0} events ingested
              </p>
            </div>
            <div className="flex items-center gap-2">
              {watcher.is_running ? (
                <button
                  onClick={() => runAction(stopLogWatcher, 'Local log watcher stopped.')}
                  disabled={busy}
                  className="px-3 py-1 rounded bg-red-500/15 text-red-400 border border-red-500/30 text-xs font-mono"
                >
                  Stop
                </button>
              ) : (
                <button
                  onClick={() => runAction(startLogWatcher, 'Local log watcher started.')}
                  disabled={busy}
                  className="px-3 py-1 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-xs font-mono"
                >
                  Start
                </button>
              )}
              <button
                onClick={() => runAction(scanWatchedLogsNow, 'Scanned watched local files.')}
                disabled={busy}
                className="px-3 py-1 rounded bg-gray-900 border border-gray-700 text-cyan-400 text-xs font-mono"
              >
                Scan Now
              </button>
            </div>
          </div>

          {/* Add Path Controls */}
          <form onSubmit={handleAddManualPath} className="flex flex-wrap gap-2 text-xs font-mono">
            <input
              type="text"
              value={newPath}
              onChange={(e) => setNewPath(e.target.value)}
              placeholder="C:\logs\auth.log or folder path"
              className="flex-1 min-w-[200px] bg-black/50 border border-gray-700 rounded-lg px-3 py-1.5 text-white focus:outline-none focus:border-cyan-500"
            />
            <button
              type="submit"
              disabled={busy || !newPath.trim()}
              className="px-3 py-1.5 rounded-lg bg-cyan-600/20 border border-cyan-500/40 text-cyan-300 font-semibold disabled:opacity-40"
            >
              Add Path
            </button>
            {electron?.selectPaths && (
              <>
                <button
                  type="button"
                  onClick={() => handleBrowsePaths('directory')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-gray-900 border border-gray-700 text-slate-300 hover:text-cyan-400"
                >
                  <FolderPlus className="w-3.5 h-3.5" />
                  <span>Folder</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleBrowsePaths('file')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-gray-900 border border-gray-700 text-slate-300 hover:text-cyan-400"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>File</span>
                </button>
              </>
            )}
          </form>

          {/* Watched Paths List */}
          <div className="space-y-2 text-xs font-mono max-h-48 overflow-y-auto">
            {(watcher.watched_paths || []).length === 0 ? (
              <p className="text-slate-500 py-4 text-center">
                No local files or directories added yet.
              </p>
            ) : (
              watcher.watched_paths.map((wp) => (
                <div key={wp} className="p-2.5 rounded-lg bg-black/40 border border-gray-800 flex items-center justify-between gap-2">
                  <span className="text-slate-200 truncate" title={wp}>{wp}</span>
                  <button
                    onClick={() => runAction(() => removeWatchedPath(wp), 'Removed watched path.')}
                    className="text-slate-400 hover:text-red-400 shrink-0"
                    title="Remove"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent Windows Events & Quick Links */}
      <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white">Recent Local Windows Events</h3>
          <div className="flex items-center gap-3 text-xs font-mono">
            <Link to="/icmp" className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">
              <Radio className="w-3.5 h-3.5" />
              <span>Live ICMP Monitor</span>
            </Link>
            <Link to="/alerts" className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">
              <span>View Alerts</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        {(winEvt.recent_events || []).length === 0 ? (
          <p className="text-xs font-mono text-slate-500">
            No Windows events collected in this session yet. Click &quot;Collect Now&quot; or &quot;Start&quot; above.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="border-b border-gray-800 text-slate-400 uppercase text-[10px]">
                <tr>
                  <th className="py-2 px-3">Time</th>
                  <th className="py-2 px-3">Channel</th>
                  <th className="py-2 px-3">Event ID</th>
                  <th className="py-2 px-3">Type</th>
                  <th className="py-2 px-3">Source IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800/60">
                {winEvt.recent_events.slice().reverse().slice(0, 10).map((ev, idx) => (
                  <tr key={ev.id || idx} className="hover:bg-gray-800/30">
                    <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : 'Now'}
                    </td>
                    <td className="py-2 px-3 text-cyan-400">{ev.source}</td>
                    <td className="py-2 px-3 text-white">{ev.event_id ?? 'N/A'}</td>
                    <td className="py-2 px-3 text-slate-300">{ev.event_type}</td>
                    <td className="py-2 px-3 text-slate-400">{ev.source_ip || 'local'}</td>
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
