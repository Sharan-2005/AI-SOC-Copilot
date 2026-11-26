import React, { useState, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
  UploadCloud,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  RefreshCw,
  FileCheck,
  Info
} from 'lucide-react';
import { uploadLogFile } from '../services/api';
import { useSocRefresh } from '../context/SocRefreshContext';

const SAMPLE_LOGS = {
  auth_log: `Sep 17 14:10:01 auth-srv sshd[101]: Failed password for invalid user admin from 198.51.100.45 port 51201 ssh2
Sep 17 14:10:03 auth-srv sshd[102]: Failed password for invalid user root from 198.51.100.45 port 51202 ssh2
Sep 17 14:10:05 auth-srv sshd[103]: Failed password for invalid user deploy from 198.51.100.45 port 51203 ssh2
Sep 17 14:10:07 auth-srv sshd[104]: Failed password for invalid user ubuntu from 198.51.100.45 port 51204 ssh2
Sep 17 14:10:09 auth-srv sshd[105]: Failed password for invalid user oracle from 198.51.100.45 port 51205 ssh2
Sep 17 14:10:11 auth-srv sshd[106]: Failed password for invalid user test from 198.51.100.45 port 51206 ssh2
Sep 17 14:10:13 auth-srv sshd[107]: Failed password for invalid user backup from 198.51.100.45 port 51207 ssh2
Sep 17 14:10:15 auth-srv sshd[108]: Failed password for invalid user service from 198.51.100.45 port 51208 ssh2
Sep 17 14:10:17 auth-srv sshd[109]: Failed password for invalid user guest from 198.51.100.45 port 51209 ssh2
Sep 17 14:10:19 auth-srv sshd[110]: Failed password for invalid user operator from 198.51.100.45 port 51210 ssh2
Sep 17 14:10:21 auth-srv sshd[111]: Failed password for invalid user sysadmin from 198.51.100.45 port 51211 ssh2
Sep 17 14:10:25 auth-srv sshd[112]: Accepted password for analyst from 10.0.0.22 port 48900 ssh2`,

  web_attack: `198.51.100.77 - - [17/Sep/2026:14:15:10 +0000] "GET /index.php?id=1' UNION SELECT username, password_hash FROM users-- HTTP/1.1" 200 4520 "-" "Mozilla/5.0"
198.51.100.77 - - [17/Sep/2026:14:15:14 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403 289 "-" "Mozilla/5.0"
198.51.100.77 - - [17/Sep/2026:14:15:18 +0000] "POST /login.php HTTP/1.1" 401 1042 "-" "Mozilla/5.0"
198.51.100.77 - - [17/Sep/2026:14:15:22 +0000] "GET /search?q=' OR 1=1-- HTTP/1.1" 200 3120 "-" "Mozilla/5.0"`,

  suricata_eve: `{"timestamp":"2026-09-17T14:20:00Z","event_type":"http","src_ip":"203.0.113.42","src_port":54112,"dest_ip":"10.0.0.5","dest_port":80,"proto":"TCP","http":{"hostname":"web-01","url":"/api/items?id=1' UNION SELECT 1,2--","http_method":"GET","status":200}}
{"timestamp":"2026-09-17T14:20:05Z","event_type":"alert","src_ip":"203.0.113.42","src_port":54113,"dest_ip":"10.0.0.5","dest_port":22,"proto":"TCP","alert":{"signature":"ET SCAN Potential SSH Scan","severity":1}}`
};

const ALLOWED_EXTENSIONS = ['.log', '.txt', '.json', '.ndjson', '.csv', '.xml'];

export default function LogUploadPage() {
  const [file, setFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const fileInputRef = useRef(null);

  useSocRefresh(() => {
    setResult(null);
    setError(null);
  });

  const isAllowedFile = (fileObj) => {
    if (!fileObj || !fileObj.name) return false;
    const name = fileObj.name.toLowerCase();
    return ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext));
  };

  const handleSelectedFile = (chosen) => {
    if (!chosen) return;
    if (!isAllowedFile(chosen)) {
      const ext = chosen.name.includes('.') ? `.${chosen.name.split('.').pop()}` : 'unknown';
      setError(
        `Unsupported file format '${ext}'. Permitted formats: .log, .txt, .json, .ndjson, .csv, .xml.`
      );
      setFile(null);
      setResult(null);
      return;
    }
    setFile(chosen);
    setError(null);
    setResult(null);
  };

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleSelectedFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      handleSelectedFile(e.target.files[0]);
      e.target.value = '';
    }
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);
    setProgress(10);
    setError(null);
    try {
      const data = await uploadLogFile(file, (pct) => setProgress(pct));
      setProgress(100);
      setResult(data);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to upload log file');
    } finally {
      setUploading(false);
    }
  };

  const handleUseSample = (sampleKey, filename) => {
    const content = SAMPLE_LOGS[sampleKey];
    const blob = new Blob([content], { type: 'text/plain' });
    const sampleFile = new File([blob], filename, { type: 'text/plain' });
    setFile(sampleFile);
    setError(null);
    setResult(null);
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div className="border-b border-gray-800 pb-4">
        <h2 className="text-xl font-bold text-white flex items-center gap-2.5">
          <UploadCloud className="w-5 h-5 text-cyan-400" />
          Log Ingestion &amp; Normalization
        </h2>
        <p className="text-xs text-slate-400 font-mono mt-1">
          Upload security logs to normalize events into Supabase and execute deterministic threat detection.
        </p>
      </div>

      {/* Supported Formats */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-xl soc-glass border border-gray-800 text-xs font-mono">
        <div className="flex items-center gap-2 text-slate-300">
          <Info className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>Supported Formats:</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {['.LOG / Syslog', '.TXT', '.JSON / .NDJSON', '.CSV', '.XML', 'Apache / Nginx', 'Suricata / Wazuh / Zeek'].map((fmt) => (
            <span
              key={fmt}
              className="px-2 py-0.5 rounded bg-black/40 border border-gray-700 text-cyan-400 text-[11px]"
            >
              {fmt}
            </span>
          ))}
        </div>
      </div>

      {/* Upload Dropzone */}
      <div className="p-6 rounded-xl soc-glass border border-gray-800 space-y-5">
        <div
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition flex flex-col items-center justify-center min-h-[180px] ${
            dragActive
              ? 'border-cyan-400 bg-cyan-500/10'
              : file
              ? 'border-emerald-500/60 bg-emerald-500/5'
              : 'border-gray-700 hover:border-gray-600 bg-black/30'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.json,.ndjson,.csv,.xml"
            onChange={handleFileChange}
            className="hidden"
          />

          {file ? (
            <div className="space-y-1.5">
              <div className="inline-flex p-2.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                <FileCheck className="w-7 h-7" />
              </div>
              <p className="text-sm font-bold text-white font-mono">{file.name}</p>
              <p className="text-xs text-slate-400 font-mono">
                {(file.size / 1024).toFixed(1)} KB — Ready
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="inline-flex p-2.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                <UploadCloud className="w-7 h-7" />
              </div>
              <div>
                <p className="text-sm font-semibold text-white">
                  Drag and drop your log file here, or <span className="text-cyan-400 underline">browse</span>
                </p>
                <p className="text-xs text-slate-400 mt-1 font-mono">
                  Supports .log, .txt, .json, .ndjson, .csv, .xml up to 15 MB
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Upload Progress Bar */}
        {uploading && (
          <div className="space-y-1.5">
            <div className="flex justify-between text-[11px] font-mono text-cyan-400">
              <span>Uploading &amp; running detection rules...</span>
              <span>{progress}%</span>
            </div>
            <div className="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-cyan-500 transition-all duration-200"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}

        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-500 font-mono">
            {file ? `Selected: ${file.name}` : 'No file selected'}
          </span>

          <button
            onClick={handleUpload}
            disabled={!file || uploading}
            className="inline-flex items-center space-x-2 px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold text-xs font-mono transition"
          >
            {uploading ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Ingesting...</span>
              </>
            ) : (
              <>
                <UploadCloud className="w-4 h-4" />
                <span>Upload &amp; Analyze</span>
              </>
            )}
          </button>
        </div>

        {error && (
          <div className="p-3.5 rounded-lg bg-red-950/40 border border-red-800 text-xs font-mono text-red-300 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Results */}
        {result && (
          <div className="p-5 rounded-xl bg-[#0d1527] border border-cyan-500/30 space-y-4">
            <div className="flex items-center justify-between border-b border-gray-800 pb-3">
              <div className="flex items-center space-x-2">
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                <h3 className="text-sm font-bold text-white font-mono">Ingestion Complete</h3>
              </div>
              <span className="text-xs font-mono text-cyan-400 uppercase bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800">
                Format: {result.format}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs font-mono">
              <div className="p-3 bg-black/40 rounded-lg border border-gray-800">
                <span className="text-slate-500 block text-[11px]">Total Records</span>
                <span className="text-white font-bold text-base mt-0.5 block">{result.total_records}</span>
              </div>
              <div className="p-3 bg-black/40 rounded-lg border border-gray-800">
                <span className="text-slate-500 block text-[11px]">Successful</span>
                <span className="text-emerald-400 font-bold text-base mt-0.5 block">{result.parsed_records}</span>
              </div>
              <div className="p-3 bg-black/40 rounded-lg border border-gray-800">
                <span className="text-slate-500 block text-[11px]">Failed</span>
                <span className={`font-bold text-base mt-0.5 block ${result.failed_records > 0 ? 'text-amber-400' : 'text-slate-400'}`}>
                  {result.failed_records}
                </span>
              </div>
              <div className="p-3 bg-black/40 rounded-lg border border-gray-800">
                <span className="text-slate-500 block text-[11px]">Alerts Generated</span>
                <span className={`font-bold text-base mt-0.5 block ${result.alerts_created > 0 ? 'text-red-400' : 'text-cyan-400'}`}>
                  {result.alerts_created}
                </span>
              </div>
              <div className="p-3 bg-black/40 rounded-lg border border-gray-800">
                <span className="text-slate-500 block text-[11px]">Incidents</span>
                <span className="text-cyan-400 font-bold text-base mt-0.5 block">
                  {result.incidents_created ?? 0}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-3 pt-2 border-t border-gray-800/80">
              <Link
                to="/alerts"
                className="inline-flex items-center space-x-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-medium transition"
              >
                <span>View Alerts ({result.alerts_created})</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                to="/events"
                className="inline-flex items-center space-x-1.5 px-3.5 py-1.5 rounded-lg bg-gray-800 hover:bg-gray-700 border border-gray-700 text-slate-300 text-xs font-mono font-medium transition"
              >
                <span>View Event Stream</span>
              </Link>
            </div>
          </div>
        )}
      </div>

      {/* Quick Demo Presets */}
      <div className="p-5 rounded-xl soc-glass border border-gray-800 space-y-3">
        <h4 className="text-xs font-mono uppercase text-slate-400 tracking-wider">Sample Log Presets</h4>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
          <button
            onClick={() => handleUseSample('auth_log', 'auth_brute_force.log')}
            className="p-3 rounded-lg bg-black/40 hover:bg-black/70 border border-gray-800 hover:border-cyan-500/50 text-left transition space-y-1"
          >
            <div className="flex items-center justify-between text-cyan-400 font-bold">
              <span>Linux Auth Log</span>
              <span className="text-[10px] text-slate-500">.LOG</span>
            </div>
            <p className="text-[11px] text-slate-400">11 failed SSH logins (RULE_01 / T1110).</p>
          </button>

          <button
            onClick={() => handleUseSample('web_attack', 'access_attack.log')}
            className="p-3 rounded-lg bg-black/40 hover:bg-black/70 border border-gray-800 hover:border-cyan-500/50 text-left transition space-y-1"
          >
            <div className="flex items-center justify-between text-cyan-400 font-bold">
              <span>Apache / Nginx Log</span>
              <span className="text-[10px] text-slate-500">.LOG</span>
            </div>
            <p className="text-[11px] text-slate-400">SQLi &amp; Path Traversal (RULE_04 / T1190).</p>
          </button>

          <button
            onClick={() => handleUseSample('suricata_eve', 'suricata_eve.ndjson')}
            className="p-3 rounded-lg bg-black/40 hover:bg-black/70 border border-gray-800 hover:border-cyan-500/50 text-left transition space-y-1"
          >
            <div className="flex items-center justify-between text-cyan-400 font-bold">
              <span>Suricata EVE NDJSON</span>
              <span className="text-[10px] text-slate-500">.NDJSON</span>
            </div>
            <p className="text-[11px] text-slate-400">Suricata HTTP SQLi &amp; SSH scan events.</p>
          </button>
        </div>
      </div>
    </div>
  );
}
