import React, { useState, useEffect } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import {
  Sparkles,
  Send,
  AlertTriangle,
  ShieldCheck,
  Globe,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Bot,
  User,
  ExternalLink
} from 'lucide-react';
import {
  fetchAlerts,
  fetchIncidents,
  fetchAiStatus,
  chatWithCopilot
} from '../services/api';

const QUICK_PROMPTS = [
  'Explain this alert and why it triggered.',
  'Why was this IP flagged?',
  'Summarize this incident and its timeline.',
  'What should I investigate next?',
  'Explain the MITRE techniques involved.'
];

export default function CopilotPage() {
  const [searchParams] = useSearchParams();
  const initialAlertId = searchParams.get('alertId') || '';
  const initialIncidentId = searchParams.get('incidentId') || '';

  const [aiStatus, setAiStatus] = useState({ status: 'CHECKING', configured: false, connected: false });
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [selectedAlertId, setSelectedAlertId] = useState(initialAlertId);
  const [selectedIncidentId, setSelectedIncidentId] = useState(initialIncidentId);

  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState([]);
  const [expandedEvidenceIdx, setExpandedEvidenceIdx] = useState(null);

  useEffect(() => {
    const init = async () => {
      try {
        const [statusRes, alertsRes, incRes] = await Promise.all([
          fetchAiStatus(false).catch(() => ({ status: 'OFFLINE', connected: false })),
          fetchAlerts({ page: 1, limit: 25 }).catch(() => ({ items: [] })),
          fetchIncidents({ page: 1, limit: 25 }).catch(() => ({ items: [] }))
        ]);
        setAiStatus(statusRes);
        setAlerts(alertsRes.items || []);
        setIncidents(incRes.items || []);
      } catch {
        // handled cleanly per request
      }
    };
    init();
  }, []);

  const handleSend = async (promptText = null) => {
    const query = (promptText ?? input).trim();
    if (!query || sending) return;

    const userMsg = {
      role: 'user',
      text: query,
      timestamp: new Date().toLocaleTimeString()
    };
    setMessages((prev) => [...prev, userMsg]);
    if (promptText === null) setInput('');
    setSending(true);

    try {
      const ctx = {};
      if (selectedAlertId) ctx.alert_id = Number(selectedAlertId);
      if (selectedIncidentId) ctx.incident_id = Number(selectedIncidentId);

      const res = await chatWithCopilot(query, ctx);
      setAiStatus((prev) => ({
        ...prev,
        status: res.ai_status || prev.status,
        connected: res.ai_available
      }));

      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          data: res,
          timestamp: new Date().toLocaleTimeString()
        }
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          role: 'error',
          text: err.response?.data?.detail || err.message || 'Failed to query AI Copilot.',
          timestamp: new Date().toLocaleTimeString()
        }
      ]);
    } finally {
      setSending(false);
    }
  };

  const statusColor =
    aiStatus.status === 'ONLINE'
      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
      : aiStatus.status === 'RATE LIMITED'
      ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
      : aiStatus.status === 'NOT CONFIGURED'
      ? 'bg-gray-500/10 text-slate-400 border-gray-600'
      : 'bg-red-500/10 text-red-400 border-red-500/30';

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-cyan-400" />
            AI SOC Copilot
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Evidence-grounded investigation assistant backed by Supabase telemetry &amp; VirusTotal.
          </p>
        </div>

        <div className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold self-start sm:self-auto ${statusColor}`}>
          <span className={`w-2 h-2 rounded-full ${aiStatus.status === 'ONLINE' ? 'bg-emerald-400' : 'bg-amber-400'}`} />
          <span>Gemini: {aiStatus.status || 'UNKNOWN'}</span>
          {aiStatus.model && <span className="text-[10px] opacity-80">({aiStatus.model})</span>}
        </div>
      </div>

      {/* Context Binding Bar */}
      <div className="p-4 rounded-xl soc-glass border border-gray-800 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
        <div>
          <label className="text-slate-400 block mb-1.5">Focus Alert (Optional)</label>
          <select
            value={selectedAlertId}
            onChange={(e) => setSelectedAlertId(e.target.value)}
            className="w-full bg-black/50 border border-gray-700 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Recent Alerts (Auto-detect IDs from prompt)</option>
            {alerts.map((a) => (
              <option key={a.id} value={a.id}>
                #{a.id} [{a.severity}] {a.title} ({a.source_ip || 'local'})
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="text-slate-400 block mb-1.5">Focus Incident (Optional)</label>
          <select
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            className="w-full bg-black/50 border border-gray-700 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Recent Incidents (Auto-detect IDs from prompt)</option>
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                #{inc.id} [{inc.severity}] {inc.title}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Quick Prompts */}
      <div className="flex flex-wrap gap-2">
        {QUICK_PROMPTS.map((q) => (
          <button
            key={q}
            type="button"
            disabled={sending}
            onClick={() => handleSend(q)}
            className="px-3 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 hover:border-cyan-500/40 text-xs font-mono text-slate-300 hover:text-cyan-400 transition disabled:opacity-50"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Conversation Feed */}
      <div className="rounded-xl soc-glass border border-gray-800 p-5 space-y-4 min-h-[340px] max-h-[560px] overflow-y-auto">
        {messages.length === 0 ? (
          <div className="py-12 text-center space-y-2">
            <Bot className="w-8 h-8 text-cyan-400 mx-auto opacity-80" />
            <h3 className="text-sm font-semibold text-white">Ask about any alert, incident, or IP</h3>
            <p className="text-xs text-slate-400 max-w-md mx-auto font-mono">
              Select an alert or incident above, or ask a question below. All responses separate observed telemetry facts from threat intelligence and AI recommendations.
            </p>
          </div>
        ) : (
          messages.map((msg, idx) => {
            if (msg.role === 'user') {
              return (
                <div key={idx} className="flex justify-end">
                  <div className="max-w-2xl rounded-xl bg-cyan-500/15 border border-cyan-500/30 px-4 py-3 text-xs font-mono space-y-1">
                    <div className="flex items-center gap-1.5 text-[10px] text-cyan-400">
                      <User className="w-3 h-3" />
                      <span>Analyst • {msg.timestamp}</span>
                    </div>
                    <p className="text-white leading-relaxed">{msg.text}</p>
                  </div>
                </div>
              );
            }

            if (msg.role === 'error') {
              return (
                <div key={idx} className="p-3 rounded-lg bg-red-950/40 border border-red-800 text-xs font-mono text-red-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                  <span>{msg.text}</span>
                </div>
              );
            }

            const d = msg.data;
            const showRaw = expandedEvidenceIdx === idx;
            return (
              <div key={idx} className="rounded-xl bg-black/40 border border-gray-800 p-4 space-y-4 text-xs font-mono">
                <div className="flex items-center justify-between border-b border-gray-800 pb-2">
                  <div className="flex items-center gap-2 text-cyan-400">
                    <Bot className="w-4 h-4" />
                    <span className="font-semibold">
                      {d.fallback_mode ? 'Deterministic Evidence Fallback' : `AI Copilot (${d.model})`}
                    </span>
                  </div>
                  <span className="text-[10px] text-slate-500">{msg.timestamp}</span>
                </div>

                {d.fallback_mode && d.fallback_message && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    <span>{d.fallback_message}</span>
                  </div>
                )}

                {d.insufficient_evidence && (
                  <div className="p-2.5 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-300 text-[11px]">
                    Insufficient telemetry in the database to confirm this query completely.
                  </div>
                )}

                <p className="text-slate-200 leading-relaxed whitespace-pre-line">{d.answer}</p>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  {/* Observed Facts */}
                  <div className="p-3 rounded-lg bg-gray-900/60 border border-gray-800 space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-cyan-400">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Observed Facts</span>
                    </div>
                    {d.observed_facts?.length ? (
                      <ul className="list-disc list-inside space-y-1 text-[11px] text-slate-300">
                        {d.observed_facts.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[11px] text-slate-500">No specific telemetry facts cited.</p>
                    )}
                  </div>

                  {/* Threat Intel */}
                  <div className="p-3 rounded-lg bg-gray-900/60 border border-gray-800 space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-purple-400">
                      <Globe className="w-3.5 h-3.5" />
                      <span>Threat Intelligence</span>
                    </div>
                    {d.threat_intel_findings?.length ? (
                      <ul className="list-disc list-inside space-y-1 text-[11px] text-slate-300">
                        {d.threat_intel_findings.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[11px] text-slate-500">No external threat intel matches cited.</p>
                    )}
                  </div>

                  {/* AI Recommendations */}
                  <div className="p-3 rounded-lg bg-gray-900/60 border border-gray-800 space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Recommendations</span>
                    </div>
                    {d.recommendations?.length ? (
                      <ul className="list-disc list-inside space-y-1 text-[11px] text-slate-300">
                        {d.recommendations.map((r, i) => (
                          <li key={i}>{r}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[11px] text-slate-500">No immediate actions suggested.</p>
                    )}
                  </div>
                </div>

                {/* Collapsible Technical Evidence */}
                {d.evidence_used && (
                  <div className="pt-2 border-t border-gray-800/80">
                    <button
                      type="button"
                      onClick={() => setExpandedEvidenceIdx(showRaw ? null : idx)}
                      className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 hover:text-cyan-400 transition"
                    >
                      {showRaw ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      <span>{showRaw ? 'Hide Evidence JSON' : 'Inspect Evidence Used'}</span>
                    </button>

                    {showRaw && (
                      <div className="mt-2 soc-terminal-box bg-black/60 rounded-lg p-3 border border-gray-800 overflow-x-auto max-h-60">
                        <pre className="text-[11px] text-cyan-300 leading-relaxed">
                          {JSON.stringify(d.evidence_used, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Input Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          handleSend();
        }}
        className="flex gap-3"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask AI SOC Copilot (e.g. Explain alert #1 or summarize incident #2)..."
          className="flex-1 bg-black/50 border border-gray-700 rounded-xl px-4 py-3 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold transition"
        >
          <Send className="w-4 h-4" />
          <span>{sending ? 'Analyzing...' : 'Ask Copilot'}</span>
        </button>
      </form>
    </div>
  );
}
