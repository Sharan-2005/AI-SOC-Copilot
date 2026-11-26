import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  ArrowLeft,
  Sparkles,
  ExternalLink,
  Calendar,
  Activity,
  RefreshCw,
  AlertTriangle,
  ShieldCheck,
  CheckCircle2
} from 'lucide-react';
import {
  fetchIncidentById,
  fetchAlertById,
  updateIncident,
  analyzeIncidentWithAi
} from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorMessage from '../components/ErrorMessage';
import { useSocRefresh } from '../context/SocRefreshContext';

export default function IncidentDetailsPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [incident, setIncident] = useState(null);
  const [correlatedAlerts, setCorrelatedAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [statusUpdating, setStatusUpdating] = useState(false);

  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState(null);

  const loadIncident = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchIncidentById(id);
      setIncident(data);
      if (data.alert_ids && data.alert_ids.length > 0) {
        const alertPromises = data.alert_ids.map((aId) => fetchAlertById(aId).catch(() => null));
        const alerts = await Promise.all(alertPromises);
        const validAlerts = alerts
          .filter(Boolean)
          .sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
        setCorrelatedAlerts(validAlerts);
      } else {
        setCorrelatedAlerts([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load incident details');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIncident();
  }, [id]);

  useSocRefresh(() => {
    navigate('/incidents');
  });

  const handleStatusChange = async (newStatus) => {
    setStatusUpdating(true);
    try {
      const updated = await updateIncident(id, { status: newStatus });
      setIncident((prev) => ({ ...prev, status: updated.status }));
    } catch (err) {
      window.alert(`Failed to update incident: ${err.message}`);
    } finally {
      setStatusUpdating(false);
    }
  };

  const handleRunAiSynthesis = async (refresh = false) => {
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await analyzeIncidentWithAi(id, refresh);
      setAiAnalysis(res);
    } catch (err) {
      setAiError(err.response?.data?.detail || err.message || 'Failed to generate AI incident summary');
    } finally {
      setAiLoading(false);
    }
  };

  if (loading) return <LoadingSpinner message={`Loading incident #${id}...`} />;
  if (error || !incident) return <ErrorMessage message={error || 'Incident not found'} onRetry={loadIncident} />;

  const uniqueSourceIps = Array.from(new Set(correlatedAlerts.map((a) => a.source_ip).filter(Boolean)));
  const uniqueDestIps = Array.from(new Set(correlatedAlerts.map((a) => a.destination_ip).filter(Boolean)));

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Top Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <Link
          to="/incidents"
          className="inline-flex items-center space-x-2 text-xs font-mono text-slate-400 hover:text-cyan-400 transition"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Incidents</span>
        </Link>

        <div className="flex items-center space-x-3">
          <span className="text-xs font-mono text-slate-400">Status:</span>
          <select
            value={incident.status}
            disabled={statusUpdating}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="bg-black/60 border border-gray-700 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="OPEN">OPEN</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="CONTAINED">CONTAINED</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
        </div>
      </div>

      {/* Incident Overview */}
      <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-gray-800 pb-4">
          <div className="space-y-1">
            <div className="flex items-center space-x-3">
              <span className="text-xs font-mono text-cyan-400 font-semibold">INCIDENT #{incident.id}</span>
              <SeverityBadge severity={incident.severity} />
              <StatusBadge status={incident.status} />
            </div>
            <h2 className="text-xl font-bold text-white mt-1">{incident.title}</h2>
          </div>

          <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
            <Calendar className="w-3.5 h-3.5 text-cyan-400" />
            <span>Created: {new Date(incident.created_at).toLocaleString()}</span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Correlated Alerts</span>
            <span className="text-cyan-400 font-semibold mt-1 block">{correlatedAlerts.length} Alerts</span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Sources</span>
            <span className="text-white font-semibold mt-1 block">
              {uniqueSourceIps.length > 0 ? uniqueSourceIps.join(', ') : 'N/A'}
            </span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Targets</span>
            <span className="text-white font-semibold mt-1 block">
              {uniqueDestIps.length > 0 ? uniqueDestIps.join(', ') : 'N/A'}
            </span>
          </div>
          <div className="p-3.5 rounded-lg bg-black/40 border border-gray-800">
            <span className="text-slate-500 block">Confidence</span>
            <span className="text-cyan-400 font-semibold mt-1 block">
              {incident.confidence != null ? `${Math.round(incident.confidence * 100)}%` : '85%'}
            </span>
          </div>
        </div>

        <p className="text-xs text-slate-300 font-mono bg-black/30 p-3.5 rounded-lg border border-gray-800 leading-relaxed">
          {incident.summary || incident.description || 'No incident narrative recorded.'}
        </p>
      </div>

      {/* Gemini AI Incident Synthesis */}
      <div className="p-6 rounded-xl soc-glass border border-cyan-500/20 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Sparkles className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">AI Incident Investigation &amp; Summary</h3>
              <p className="text-xs text-slate-400">Synthesize correlated alerts, IOCs, and response actions</p>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <Link
              to={`/copilot?incidentId=${incident.id}`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-700 text-slate-300 text-xs font-mono transition"
            >
              <span>Ask Copilot</span>
              <ExternalLink className="w-3 h-3" />
            </Link>

            <button
              onClick={() => handleRunAiSynthesis(Boolean(aiAnalysis))}
              disabled={aiLoading}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold transition"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${aiLoading ? 'animate-spin' : ''}`} />
              <span>{aiLoading ? 'Synthesizing...' : aiAnalysis ? 'Re-analyze' : 'Generate AI Summary'}</span>
            </button>
          </div>
        </div>

        {aiError && <ErrorMessage message={aiError} />}

        {!aiAnalysis && !aiLoading && (
          <div className="p-4 rounded-lg bg-black/40 border border-gray-800 text-xs font-mono text-slate-400">
            Click <span className="text-cyan-400 font-semibold">Generate AI Summary</span> to reconstruct the attack progression and recommended containment steps from correlated evidence.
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

            <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-cyan-400 font-semibold">Executive Summary</span>
                <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px]">
                  Phase: {aiAnalysis.kill_chain_phase}
                </span>
              </div>
              <p className="text-slate-200 leading-relaxed">{aiAnalysis.summary}</p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
                <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Attack Progression / Evidence
                </span>
                <ul className="list-disc list-inside space-y-1 text-slate-300">
                  {(aiAnalysis.likely_attack_chain || aiAnalysis.supporting_evidence || []).map((item, idx) => (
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
                  {(aiAnalysis.recommended_actions || []).map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Chronological Attack Timeline */}
      <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-5">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            Correlated Attack Timeline ({correlatedAlerts.length})
          </h3>
        </div>

        {correlatedAlerts.length === 0 ? (
          <div className="p-6 text-center text-xs font-mono text-slate-500">
            No alerts linked to this incident yet.
          </div>
        ) : (
          <div className="relative pl-6 space-y-5 before:absolute before:left-2.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-gray-800">
            {correlatedAlerts.map((alert, idx) => (
              <div key={alert.id} className="relative">
                <div className="absolute -left-6 top-1 w-3 h-3 rounded-full bg-cyan-400 ring-4 ring-gray-900" />
                <div className="p-4 rounded-lg bg-black/40 border border-gray-800 space-y-2">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="flex items-center space-x-2">
                      <span className="text-xs font-mono text-slate-500">Step {idx + 1}</span>
                      <h4 className="text-xs font-bold text-white">{alert.title}</h4>
                      <SeverityBadge severity={alert.severity} />
                    </div>
                    <span className="text-[11px] font-mono text-slate-400">
                      {new Date(alert.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="text-xs font-mono text-slate-400 leading-relaxed">
                    {alert.description || 'Detection rule triggered.'}
                  </p>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-gray-800/80 text-[11px] font-mono">
                    <div className="flex flex-wrap items-center gap-3 text-slate-400">
                      <span>Source: <span className="text-cyan-400">{alert.source_ip || 'N/A'}</span></span>
                      <span>Target: <span className="text-slate-300">{alert.destination_ip || 'N/A'}</span></span>
                      <span>Rule: <span className="text-cyan-400">{alert.detection_rule}</span></span>
                    </div>
                    <Link
                      to={`/alerts/${alert.id}`}
                      className="inline-flex items-center space-x-1 text-cyan-400 hover:text-cyan-300 transition"
                    >
                      <span>Inspect Alert</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
