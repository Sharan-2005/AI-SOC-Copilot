import React, { useState, useEffect } from 'react';
import { KeyRound, X, Save, RefreshCw, ShieldCheck, AlertTriangle, CheckCircle2 } from 'lucide-react';

export default function DesktopConfigModal({ isOpen, onClose, onSaved }) {
  const electron = typeof window !== 'undefined' ? window.electronAPI : null;

  const [status, setStatus] = useState(null);
  const [databaseUrl, setDatabaseUrl] = useState('');
  const [geminiApiKey, setGeminiApiKey] = useState('');
  const [geminiModel, setGeminiModel] = useState('gemini-3.5-flash-lite');
  const [vtApiKey, setVtApiKey] = useState('');
  const [abuseApiKey, setAbuseApiKey] = useState('');
  const [protectedTargets, setProtectedTargets] = useState('127.0.0.1');
  const [backgroundMonitoring, setBackgroundMonitoring] = useState(true);

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);

  useEffect(() => {
    if (!isOpen || !electron) return;
    let active = true;
    const load = async () => {
      try {
        const [cfg, bg] = await Promise.all([
          electron.getConfigStatus(),
          electron.getBackgroundMonitoring ? electron.getBackgroundMonitoring() : Promise.resolve(true),
        ]);
        if (!active) return;
        setStatus(cfg);
        if (cfg?.geminiModel) setGeminiModel(cfg.geminiModel);
        if (cfg?.protectedTargetIps) setProtectedTargets(cfg.protectedTargetIps);
        setBackgroundMonitoring(Boolean(bg));
        // Never prefill secret values into React state
        setDatabaseUrl('');
        setGeminiApiKey('');
        setVtApiKey('');
        setAbuseApiKey('');
      } catch (err) {
        if (active) setError(err.message || 'Could not load configuration status');
      }
    };
    load();
    return () => {
      active = false;
    };
  }, [isOpen, electron]);

  if (!isOpen || !electron) return null;

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSuccess(null);
    try {
      const payload = {
        GEMINI_MODEL: geminiModel.trim() || 'gemini-3.5-flash-lite',
        PROTECTED_TARGET_IPS: protectedTargets.trim() || '127.0.0.1',
      };
      if (databaseUrl.trim()) payload.DATABASE_URL = databaseUrl.trim();
      if (geminiApiKey.trim()) payload.GEMINI_API_KEY = geminiApiKey.trim();
      if (vtApiKey.trim()) payload.VIRUSTOTAL_API_KEY = vtApiKey.trim();
      if (abuseApiKey.trim()) payload.ABUSEIPDB_API_KEY = abuseApiKey.trim();

      if (electron.setBackgroundMonitoring) {
        await electron.setBackgroundMonitoring(backgroundMonitoring);
      }

      const res = await electron.saveConfig(payload);
      if (res?.ok) {
        setSuccess('Encrypted configuration saved to protected Windows AppData and backend restarted.');
        if (onSaved) onSaved();
      } else {
        setError(res?.error || 'Failed to save configuration');
      }
    } catch (err) {
      setError(err.message || 'Failed to save desktop configuration');
    } finally {
      setSaving(false);
    }
  };

  const badge = (configured) =>
    configured ? (
      <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
        CONFIGURED
      </span>
    ) : (
      <span className="px-2 py-0.5 rounded text-[10px] bg-amber-500/15 text-amber-400 border border-amber-500/30">
        NOT SET
      </span>
    );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/75 backdrop-blur-sm" onClick={!saving ? onClose : undefined} />
      <div className="relative w-full max-w-xl bg-[#111827] border border-cyan-500/30 rounded-xl p-6 shadow-2xl z-10 space-y-4 soc-glass max-h-[90vh] overflow-y-auto">
        <div className="flex items-start justify-between border-b border-gray-800 pb-3">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-cyan-400">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white">Desktop API &amp; Monitoring Configuration</h3>
              <p className="text-[11px] font-mono text-slate-400">
                Secrets are encrypted via Windows DPAPI in AppData and never packaged in the EXE.
              </p>
            </div>
          </div>
          <button onClick={onClose} disabled={saving} className="text-slate-400 hover:text-white p-1">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSave} className="space-y-3.5 text-xs font-mono">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <label className="text-slate-300">Supabase PostgreSQL URL (DATABASE_URL)</label>
              {badge(status?.hasDatabaseUrl)}
            </div>
            <input
              type="password"
              value={databaseUrl}
              onChange={(e) => setDatabaseUrl(e.target.value)}
              placeholder={status?.hasDatabaseUrl ? '•••••••• (Leave blank to keep existing)' : 'postgresql://postgres....@aws-0-...pooler.supabase.com:5432/postgres'}
              className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <label className="text-slate-300">Google Gemini API Key</label>
                {badge(status?.hasGeminiKey)}
              </div>
              <input
                type="password"
                value={geminiApiKey}
                onChange={(e) => setGeminiApiKey(e.target.value)}
                placeholder={status?.hasGeminiKey ? '•••••••• (Keep existing)' : 'Enter Gemini API key'}
                className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1">
              <label className="text-slate-300 block">Gemini Model</label>
              <select
                value={geminiModel}
                onChange={(e) => setGeminiModel(e.target.value)}
                className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
              >
                <option value="gemini-3.5-flash-lite">gemini-3.5-flash-lite</option>
                <option value="gemini-3.8-flash">gemini-3.8-flash</option>
                <option value="gemini-3.1-pro-preview">gemini-3.1-pro-preview</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <label className="text-slate-300">VirusTotal API Key</label>
                {badge(status?.hasVirusTotalKey)}
              </div>
              <input
                type="password"
                value={vtApiKey}
                onChange={(e) => setVtApiKey(e.target.value)}
                placeholder={status?.hasVirusTotalKey ? '•••••••• (Keep existing)' : 'Enter VirusTotal key'}
                className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <label className="text-slate-300">AbuseIPDB Key (Optional)</label>
                {badge(status?.hasAbuseIpdbKey)}
              </div>
              <input
                type="password"
                value={abuseApiKey}
                onChange={(e) => setAbuseApiKey(e.target.value)}
                placeholder={status?.hasAbuseIpdbKey ? '•••••••• (Keep existing)' : 'Optional'}
                className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-slate-300 block">Protected Target IPs (Comma-separated)</label>
            <input
              type="text"
              value={protectedTargets}
              onChange={(e) => setProtectedTargets(e.target.value)}
              placeholder="127.0.0.1"
              className="w-full bg-black/50 border border-gray-700 rounded-lg p-2.5 text-white focus:outline-none focus:border-cyan-500"
            />
          </div>

          <label className="flex items-center gap-2.5 p-3 rounded-lg bg-black/30 border border-gray-800 cursor-pointer">
            <input
              type="checkbox"
              checked={backgroundMonitoring}
              onChange={(e) => setBackgroundMonitoring(e.target.checked)}
              className="accent-cyan-500"
            />
            <span className="text-slate-300">
              Continue monitoring in Windows System Tray when dashboard window is closed
            </span>
          </label>

          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{success}</span>
            </div>
          )}

          <div className="flex items-center justify-between pt-3 border-t border-gray-800">
            <span className="text-[10px] text-slate-500 flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              Stored locally in userData
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={saving}
                className="px-4 py-2 rounded-lg bg-gray-800 hover:bg-gray-700 text-slate-300"
              >
                Close
              </button>
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold disabled:opacity-50"
              >
                {saving ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
                <span>{saving ? 'Saving & Restarting...' : 'Save & Apply'}</span>
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
