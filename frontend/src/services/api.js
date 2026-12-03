import axios from 'axios';

const configuredApiUrl = (import.meta.env.VITE_API_URL || '').trim().replace(/\/+$/, '');
const API_BASE_URL = configuredApiUrl
  ? (configuredApiUrl.endsWith('/api') ? configuredApiUrl : `${configuredApiUrl}/api`)
  : '/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: configuredApiUrl ? 60000 : 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// 1. Health Probe
export const checkHealth = async (probe = false) => {
  const res = await api.get('/health', { params: probe ? { probe: true } : {} });
  return res.data;
};

// 2. Dashboard Stats
export const fetchDashboardStats = async () => {
  const res = await api.get('/dashboard/stats');
  return res.data;
};

// 3. Events
export const fetchEvents = async (params = {}) => {
  const res = await api.get('/events', { params });
  return res.data;
};

export const fetchEventById = async (id) => {
  const res = await api.get(`/events/${id}`);
  return res.data;
};

export const createEvent = async (data) => {
  const res = await api.post('/events', data);
  return res.data;
};

// 4. Alerts
export const fetchAlerts = async (params = {}) => {
  const res = await api.get('/alerts', { params });
  return res.data;
};

export const fetchAlertById = async (id) => {
  const res = await api.get(`/alerts/${id}`);
  return res.data;
};

export const createAlert = async (data) => {
  const res = await api.post('/alerts', data);
  return res.data;
};

export const updateAlert = async (id, data) => {
  const res = await api.patch(`/alerts/${id}`, data);
  return res.data;
};

export const deleteAlert = async (id) => {
  const res = await api.delete(`/alerts/${id}`);
  return res.data;
};

// 5. Incidents
export const fetchIncidents = async (params = {}) => {
  const res = await api.get('/incidents', { params });
  return res.data;
};

export const fetchIncidentById = async (id) => {
  const res = await api.get(`/incidents/${id}`);
  return res.data;
};

export const createIncident = async (data) => {
  const res = await api.post('/incidents', data);
  return res.data;
};

export const updateIncident = async (id, data) => {
  const res = await api.patch(`/incidents/${id}`, data);
  return res.data;
};

// 6. MITRE ATT&CK & Detection Rules
export const fetchMitreTechniques = async () => {
  const res = await api.get('/mitre/techniques');
  return res.data;
};

export const fetchMitreTechnique = async (techniqueId) => {
  const res = await api.get(`/mitre/techniques/${techniqueId}`);
  return res.data;
};

export const fetchDetectionRules = async () => {
  const res = await api.get('/mitre/rules');
  return res.data;
};

// 7. Log Ingestion & Upload
export const uploadLogFile = async (file, onProgress = null) => {
  const formData = new FormData();
  formData.append('file', file);
  const res = await api.post('/logs/upload', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
    timeout: 180000,
    onUploadProgress: onProgress
      ? (evt) => {
          if (evt.total) {
            onProgress(Math.round((evt.loaded * 100) / evt.total));
          }
        }
      : undefined,
  });
  return res.data;
};

// 8. Attack Simulator
export const simulateAttack = async (scenario) => {
  const endpoint =
    scenario === 'brute_force'
      ? '/simulator/brute-force'
      : scenario === 'port_scan'
      ? '/simulator/port-scan'
      : scenario === 'icmp_flood'
      ? '/simulator/icmp-flood'
      : scenario === 'icmp_ddos'
      ? '/simulator/icmp-ddos'
      : '/simulator/web-attack';
  const res = await api.post(endpoint);
  return res.data;
};

// 9. System Management
export const clearSocData = async () => {
  const res = await api.delete('/system/clear-data');
  return res.data;
};

// 10. Phase 5 - Live ICMP Monitoring & DoS/DDoS Detection
export const fetchIcmpStatus = async () => {
  const res = await api.get('/icmp/status');
  return res.data;
};

export const fetchIcmpStats = async () => {
  const res = await api.get('/icmp/stats');
  return res.data;
};

export const fetchIcmpEvents = async (params = {}) => {
  const res = await api.get('/icmp/events', { params });
  return res.data;
};

export const fetchIcmpSimulationEvents = async (params = {}) => {
  const res = await api.get('/icmp/simulation-events', { params });
  return res.data;
};

export const fetchIcmpInterfaces = async (includeAdvanced = false) => {
  const res = await api.get('/icmp/interfaces', { params: { include_advanced: includeAdvanced } });
  return res.data;
};

export const fetchActiveInterface = async () => {
  const res = await api.get('/icmp/active-interface');
  return res.data;
};

export const fetchDriverStatus = async () => {
  const res = await api.get('/icmp/driver-status');
  return res.data;
};

export const fetchProtectedTargets = async () => {
  const res = await api.get('/icmp/targets');
  return res.data;
};

export const updateProtectedTargets = async (targets = []) => {
  const res = await api.put('/icmp/targets', { targets });
  return res.data;
};

export const startIcmpMonitor = async (ifaceName = null, protectedTargets = null) => {
  const payload = { interface: ifaceName };
  if (protectedTargets) {
    payload.protected_targets = protectedTargets;
  }
  const res = await api.post('/icmp/start', payload);
  return res.data;
};

export const stopIcmpMonitor = async () => {
  const res = await api.post('/icmp/stop');
  return res.data;
};

export const simulateIcmpTraffic = async (scenario, options = {}) => {
  const res = await api.post('/icmp/simulate', {
    scenario,
    count: options.count || null,
    target_ip: options.target_ip || '127.0.0.1',
    attacker_ip: options.attacker_ip || '192.168.1.185',
  });
  return res.data;
};

export const resetIcmpStats = async () => {
  const res = await api.post('/icmp/reset');
  return res.data;
};

// 11. Phase 4 - Google Gemini AI Copilot
export const fetchAiStatus = async (probe = false) => {
  const res = await api.get('/ai/status', { params: probe ? { probe: true } : {} });
  return res.data;
};

export const analyzeAlertWithAi = async (alertId, refresh = false) => {
  const res = await api.post(`/ai/analyze-alert/${alertId}`, null, {
    params: refresh ? { refresh: true } : {},
    timeout: 45000,
  });
  return res.data;
};

export const analyzeIncidentWithAi = async (incidentId, refresh = false) => {
  const res = await api.post(`/ai/analyze-incident/${incidentId}`, null, {
    params: refresh ? { refresh: true } : {},
    timeout: 45000,
  });
  return res.data;
};

export const chatWithCopilot = async (message, context = {}) => {
  const res = await api.post(
    '/ai/chat',
    { message, context },
    { timeout: 45000 }
  );
  return res.data;
};

// 12. Phase 4 - Threat Intelligence (VirusTotal / AbuseIPDB)
export const lookupIpThreatIntel = async (ip, refresh = false) => {
  const res = await api.get(`/threat-intel/ip/${encodeURIComponent(ip)}`, {
    params: refresh ? { refresh: true } : {},
    timeout: 20000,
  });
  return res.data;
};

export const lookupDomainThreatIntel = async (domain, refresh = false) => {
  const res = await api.get(`/threat-intel/domain/${encodeURIComponent(domain)}`, {
    params: refresh ? { refresh: true } : {},
    timeout: 20000,
  });
  return res.data;
};

export const lookupHashThreatIntel = async (fileHash, refresh = false) => {
  const res = await api.get(`/threat-intel/hash/${encodeURIComponent(fileHash)}`, {
    params: refresh ? { refresh: true } : {},
    timeout: 20000,
  });
  return res.data;
};

// 13. Endpoint & Local Computer Monitoring
export const fetchEndpointStatus = async () => {
  const res = await api.get('/endpoint/status');
  return res.data;
};

export const startWindowsEvents = async (channels = null) => {
  const res = await api.post('/endpoint/windows-events/start', channels ? { channels } : {});
  return res.data;
};

export const stopWindowsEvents = async () => {
  const res = await api.post('/endpoint/windows-events/stop');
  return res.data;
};

export const collectWindowsEventsNow = async () => {
  const res = await api.post('/endpoint/windows-events/collect-now');
  return res.data;
};

export const addWatchedPath = async (path) => {
  const res = await api.post('/endpoint/watched-paths', { path });
  return res.data;
};

export const removeWatchedPath = async (path) => {
  const res = await api.delete('/endpoint/watched-paths', { params: { path } });
  return res.data;
};

export const startLogWatcher = async () => {
  const res = await api.post('/endpoint/log-watcher/start');
  return res.data;
};

export const stopLogWatcher = async () => {
  const res = await api.post('/endpoint/log-watcher/stop');
  return res.data;
};

export const scanWatchedLogsNow = async () => {
  const res = await api.post('/endpoint/log-watcher/scan-now');
  return res.data;
};

export const startAllEndpointMonitors = async () => {
  const res = await api.post('/endpoint/start-all');
  return res.data;
};

export const stopAllEndpointMonitors = async () => {
  const res = await api.post('/endpoint/stop-all');
  return res.data;
};

export default api;
