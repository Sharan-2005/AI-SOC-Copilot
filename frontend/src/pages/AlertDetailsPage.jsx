import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  ArrowLeft,
  Activity,
  Clock,
  Globe,
  Layers,
  Sparkles,
  RefreshCw,
  AlertTriangle,
  ShieldCheck,
  CheckCircle2,
  ExternalLink
} from 'lucide-react';
import {
  fetchAlertById,
  fetchEventById,
  updateAlert,
  createIncident,
  analyzeAlertWithAi,
  lookupIpThreatIntel
} from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorMessage from '../components/ErrorMessage';
import { useSocRefresh } from '../context/SocRefreshContext';

export default function AlertDetailsPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [alert, setAlert] = useState(null);
  const [event, setEvent] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [creatingIncident, setCreatingIncident] = useState(false);

  // Threat Intelligence (VirusTotal)
  const [threatIntel, setThreatIntel] = useState(null);
  const [vtLoading, setVtLoading] = useState(false);

  // Gemini AI Analysis
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState(null);

  const loadDetails = async () => {
    setLoading(true);
    setError(null);
    try {
      const alertData = await fetchAlertById(id);
      setAlert(alertData);
      if (alertData.event_id) {
        try {
          const eventData = await fetchEventById(alertData.event_id);
          setEvent(eventData);
        } catch {
          // Event optional
        }
      }
      if (alertData.source_ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(alertData.source_ip)) {
        setVtLoading(true);
        lookupIpThreatIntel(alertData.source_ip, false)
          .then((vt) => setThreatIntel(vt))
          .catch(() => setThreatIntel(null))
          .finally(() => setVtLoading(false));
      }
    } catch (err) {
      setError(err.message || 'Failed to load alert details');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDetails();
  }, [id]);

  useSocRefresh(() => {
    navigate('/alerts');
  });

  const handleStatusChange = async (newStatus) => {
    try {
      const updated = await updateAlert(id, { status: newStatus });
      setAlert(updated);
    } catch (err) {
      window.alert(`Failed to update status: ${err.message}`);
    }
  };

  const handleCreateIncident = async () => {
    if (!window.confirm(`Create correlated Incident from Alert #${alert.id}?`)) return;
    setCreatingIncident(true);
    try {
      const incident = await createIncident({
        title: `Incident: ${alert.title}`,
        description: alert.description || `Correlated incident originated from alert #${alert.id}`,
        severity: alert.severity,
        status: 'OPEN',
        summary: `Created by analyst from detection rule ${alert.detection_rule}`,
        confidence: 0.85,
        alert_ids: [alert.id]
      });
      navigate(`/incidents/${incident.id}`);
    } catch (err) {
      window.alert(`Failed to create incident: ${err.message}`);
      setCreatingIncident(false);
    }
  };

  const handleRunAiAnalysis = async (refresh = false) => {
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await analyzeAlertWithAi(id, refresh);
      setAiAnalysis(res);
      const vt = res?.observed_evidence?.threat_intelligence?.virustotal;
      if (vt) setThreatIntel(vt);
    } catch (err) {
      setAiError(err.response?.data?.detail || err.message || 'Failed to run Gemini analysis');
    } finally {
      setAiLoading(false);
    }
  };

  const handleRefreshThreatIntel = async () => {
    if (!alert?.source_ip) return;
    setVtLoading(true);
    try {
      const res = await lookupIpThreatIntel(alert.source_ip, true);
      setThreatIntel(res);
    } catch (err) {
      setThreatIntel({ status: 'ERROR', error: err.response?.data?.detail || err.message });
    } finally {
      setVtLoading(false);
    }
  };

  if (loading) return <LoadingSpinner message={`Loading alert #${id}...`} />;
  if (error || !alert) return <ErrorMessage message={error || 'Alert not found'} onRetry={loadDetails} />;

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Top Actions Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <Link
          to="/alerts"
          className="inline-flex items-center space-x-2 text-xs font-mono text-slate-400 hover:text-cyan-400 transition"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Alerts</span>
        </Link>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={alert.status}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="bg-black/60 border border-gray-700 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="OPEN">Status: OPEN</option>
            <option value="INVESTIGATING">Status: INVESTIGATING</option>
            <option value="RESOLVED">Status: RESOLVED</option>
            <option value="FALSE_POSITIVE">Status: FALSE POSITIVE</option>
          </select>

          <button
            onClick={handleCreateIncident}
            disabled={creatingIncident}
            className="inline-flex items-center space-x-2 px-3.5 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-medium transition disabled:opacity-50"
          >
            <Layers className="w-4 h-4" />
            <span>{creatingIncident ? 'Creating...' : 'Promote to Incident'}</span>
          </button>
        </div>
      </div>

      {/* Main Alert Metadata */}
      <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-gray-800 pb-4">
          <div className="space-y-1">
            <div className="flex items-center space-x-3">
              <span className="text-xs font-mono text-slate-500">ALERT #{alert.id}</span>
              <SeverityBadge severity={alert.severity} />
              <StatusBadge status={alert.status} />
            </div>
            <h2 className="text-xl font-bold text-white mt-1">{alert.title}</h2>
          </div>

          <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-cyan-400" />
            <span>{new Date(alert.timestamp).toLocaleString()}</span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Detection Rule</span>
            <span className="text-cyan-400 font-semibold mt-1 block">{alert.detection_rule}</span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Source</span>
            <span className="text-white font-semibold mt-1 block">{alert.source_ip || 'N/A'}</span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Target</span>
            <span className="text-white font-semibold mt-1 block">{alert.destination_ip || 'N/A'}</span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Triggering Event</span>
            <span className="text-cyan-400 font-semibold mt-1 block">
              {alert.event_id ? `#${alert.event_id}` : 'Direct Trigger'}
            </span>
          </div>
        </div>

        <p className="text-xs text-slate-300 font-mono bg-black/30 p-3.5 rounded-lg border border-gray-800 leading-relaxed">
          {alert.description || 'No description logged.'}
        </p>
      </div>

      {/* VirusTotal Threat Intelligence Card */}
      <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-400">
              <Globe className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Threat Intelligence Enrichment (VirusTotal)</h3>
              <p className="text-xs text-slate-400">
                External IP reputation for {alert.source_ip || 'source indicator'}
              </p>
            </div>
          </div>

          {alert.source_ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(alert.source_ip) && (
            <button
              onClick={handleRefreshThreatIntel}
              disabled={vtLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-700 text-xs font-mono text-cyan-400 transition self-start sm:self-auto"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${vtLoading ? 'animate-spin' : ''}`} />
              <span>{vtLoading ? 'Checking...' : 'Check Reputation'}</span>
            </button>
          )}
        </div>

        {!alert.source_ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(alert.source_ip) ? (
          <p className="text-xs font-mono text-slate-400">
            No single public IPv4 source address on this alert for VirusTotal lookup.
          </p>
        ) : vtLoading && !threatIntel ? (
          <p className="text-xs font-mono text-slate-400">Querying Threat Intelligence...</p>
        ) : threatIntel ? (
          <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-3 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Reputation:</span>
                <span
                  className={`px-2 py-0.5 rounded font-bold uppercase ${
                    threatIntel.reputation === 'malicious'
                      ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                      : threatIntel.reputation === 'suspicious'
                      ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                      : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                  }`}
                >
                  {threatIntel.reputation || threatIntel.status}
                </span>
                {threatIntel.risk_score != null && (
                  <span className="text-slate-300">Risk Score: {threatIntel.risk_score}/100</span>
                )}
              </div>
              <span className="text-[11px] text-slate-500">
                Status: {threatIntel.status} {threatIntel.cached ? '(Cached)' : ''}
              </span>
            </div>

            {threatIntel.message && (
              <p className="text-[11px] text-slate-400">{threatIntel.message}</p>
            )}
            {threatIntel.error && (
              <p className="text-[11px] text-amber-400">{threatIntel.error}</p>
            )}

            {threatIntel.stats && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                <div className="p-2.5 rounded bg-gray-900/70 border border-gray-800">
                  <span className="text-[10px] text-slate-500 block">Malicious</span>
                  <span className="text-red-400 font-bold text-sm">{threatIntel.stats.malicious}</span>
                </div>
                <div className="p-2.5 rounded bg-gray-900/70 border border-gray-800">
                  <span className="text-[10px] text-slate-500 block">Suspicious</span>
                  <span className="text-amber-400 font-bold text-sm">{threatIntel.stats.suspicious}</span>
                </div>
                <div className="p-2.5 rounded bg-gray-900/70 border border-gray-800">
                  <span className="text-[10px] text-slate-500 block">Harmless</span>
                  <span className="text-emerald-400 font-bold text-sm">{threatIntel.stats.harmless}</span>
                </div>
                <div className="p-2.5 rounded bg-gray-900/70 border border-gray-800">
                  <span className="text-[10px] text-slate-500 block">ASN / Country</span>
                  <span className="text-slate-300 text-xs truncate block">
                    {threatIntel.as_owner || threatIntel.country || 'N/A'}
                  </span>
                </div>
              </div>
            )}
          </div>
        ) : null}
      </div>

      {/* Google Gemini AI Investigation Card */}
      <div className="p-6 rounded-xl soc-glass border border-cyan-500/20 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Sparkles className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Google Gemini AI Investigation</h3>
              <p className="text-xs text-slate-400">
                Evidence-grounded explanation, MITRE context, and defensive actions
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <Link
              to={`/copilot?alertId=${alert.id}`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-700 text-slate-300 text-xs font-mono transition"
            >
              <span>Ask Copilot</span>
              <ExternalLink className="w-3 h-3" />
            </Link>

            <button
              onClick={() => handleRunAiAnalysis(Boolean(aiAnalysis))}
              disabled={aiLoading}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold transition"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${aiLoading ? 'animate-spin' : ''}`} />
              <span>{aiLoading ? 'Analyzing...' : aiAnalysis ? 'Re-analyze' : 'Analyze with Gemini'}</span>
            </button>
          </div>
        </div>

        {aiError && <ErrorMessage message={aiError} />}

        {!aiAnalysis && !aiLoading && (
          <div className="p-4 rounded-lg bg-black/40 border border-gray-800 text-xs font-mono text-slate-400">
            Click <span className="text-cyan-400 font-semibold">Analyze with Gemini</span> to synthesize triggering events, threat intelligence, MITRE ATT&amp;CK mapping, and recommended next steps.
          </div>
        )}

        {aiAnalysis && (
          <div className="space-y-4 text-xs font-mono">
            {aiAnalysis.fallback_mode && (
              <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>{aiAnalysis.fallback_message}</span>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-1.5">
                <span className="text-cyan-400 font-semibold block">What Happened</span>
                <p className="text-slate-200 leading-relaxed">{aiAnalysis.what_happened}</p>
              </div>
              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-1.5">
                <span className="text-cyan-400 font-semibold block">Why Detected ({aiAnalysis.rule_triggered})</span>
                <p className="text-slate-200 leading-relaxed">{aiAnalysis.why_detected}</p>
              </div>
            </div>

            <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-1.5">
              <span className="text-amber-400 font-semibold block">Possible Impact</span>
              <p className="text-slate-300 leading-relaxed">{aiAnalysis.possible_impact}</p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
                <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Supporting Evidence
                </span>
                <ul className="list-disc list-inside space-y-1 text-slate-300">
                  {(aiAnalysis.supporting_evidence || []).map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
                <span className="text-blue-400 font-semibold block">Next Investigation Steps</span>
                <ul className="list-disc list-inside space-y-1 text-slate-300">
                  {(aiAnalysis.next_investigation_steps || []).map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
                <span className="text-emerald-400 font-semibold flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Recommended Actions
                </span>
                <ul className="list-disc list-inside space-y-1 text-slate-300">
                  {(aiAnalysis.recommended_defensive_actions || []).map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Associated Event Telemetry */}
      {event && (
        <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white">Triggering Telemetry Event #{event.id}</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">Source: {event.source}</span>
          </div>

          <div className="soc-terminal-box bg-black/60 rounded-lg p-4 border border-gray-800/80 overflow-x-auto">
            <pre className="text-xs font-mono text-cyan-300 leading-relaxed">
              {JSON.stringify(event.raw_data || event, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
