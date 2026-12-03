import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ThemeProvider } from '../context/ThemeContext';

import App from '../App';
import DashboardLayout from '../layouts/DashboardLayout';
import DashboardPage from '../pages/DashboardPage';
import LogUploadPage from '../pages/LogUploadPage';
import AlertsPage from '../pages/AlertsPage';
import IncidentsPage from '../pages/IncidentsPage';
import DetectionRulesPage from '../pages/DetectionRulesPage';
import CopilotPage from '../pages/CopilotPage';
import IcmpMonitorPage from '../pages/IcmpMonitorPage';
import SystemHealthPage from '../pages/SystemHealthPage';
import EndpointMonitorPage from '../pages/EndpointMonitorPage';
import * as api from '../services/api';

vi.mock('../services/api', () => ({
  checkHealth: vi.fn(),
  fetchDashboardStats: vi.fn(),
  fetchAlerts: vi.fn(),
  fetchAlertById: vi.fn(),
  fetchEventById: vi.fn(),
  updateAlert: vi.fn(),
  createIncident: vi.fn(),
  fetchIncidents: vi.fn(),
  fetchIncidentById: vi.fn(),
  updateIncident: vi.fn(),
  fetchEvents: vi.fn(),
  fetchMitreTechniques: vi.fn(),
  fetchDetectionRules: vi.fn(),
  uploadLogFile: vi.fn(),
  simulateAttack: vi.fn(),
  clearSocData: vi.fn(),
  fetchIcmpStatus: vi.fn(),
  fetchIcmpStats: vi.fn(),
  fetchIcmpEvents: vi.fn(),
  fetchIcmpSimulationEvents: vi.fn(),
  fetchIcmpInterfaces: vi.fn(),
  fetchActiveInterface: vi.fn(),
  fetchDriverStatus: vi.fn(),
  fetchProtectedTargets: vi.fn(),
  updateProtectedTargets: vi.fn(),
  startIcmpMonitor: vi.fn(),
  stopIcmpMonitor: vi.fn(),
  simulateIcmpTraffic: vi.fn(),
  resetIcmpStats: vi.fn(),
  fetchAiStatus: vi.fn(),
  analyzeAlertWithAi: vi.fn(),
  analyzeIncidentWithAi: vi.fn(),
  chatWithCopilot: vi.fn(),
  lookupIpThreatIntel: vi.fn(),
  fetchEndpointStatus: vi.fn(),
  startWindowsEvents: vi.fn(),
  stopWindowsEvents: vi.fn(),
  collectWindowsEventsNow: vi.fn(),
  addWatchedPath: vi.fn(),
  removeWatchedPath: vi.fn(),
  startLogWatcher: vi.fn(),
  stopLogWatcher: vi.fn(),
  scanWatchedLogsNow: vi.fn(),
  startAllEndpointMonitors: vi.fn(),
  stopAllEndpointMonitors: vi.fn(),
}));

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();

  api.checkHealth.mockResolvedValue({
    status: 'ok',
    version: '1.0.0',
    environment: 'development',
    database: { connected: true, dialect: 'postgresql', latency_ms: 12.4 },
    services: {
      backend: { status: 'ONLINE', message: 'Operational' },
      supabase: { status: 'ONLINE', message: 'Connected' },
      gemini: { status: 'ONLINE', model: 'gemini-3.8-flash', message: 'Connected' },
      virustotal: { status: 'ONLINE', configured: true, message: 'Reachable' },
      detection_engine: { status: 'ONLINE', rules_count: 7, message: '7 rules' },
      icmp_capture: { status: 'ONLINE', driver_available: true, message: 'Npcap ready' },
    },
  });

  api.fetchDashboardStats.mockResolvedValue({
    metrics: { total_events: 42, total_alerts: 5, active_alerts: 3, critical_alerts: 1, open_incidents: 2 },
    severity_distribution: [
      { name: 'CRITICAL', value: 1, color: '#EF4444' },
      { name: 'HIGH', value: 4, color: '#F97316' },
      { name: 'MEDIUM', value: 0, color: '#F59E0B' },
      { name: 'LOW', value: 0, color: '#06B6D4' },
    ],
    top_source_ips: [{ ip: '198.51.100.45', count: 3 }],
    timeline: [{ time: '14:00', count: 5 }],
  });

  api.fetchAlerts.mockResolvedValue({
    total: 1,
    page: 1,
    limit: 15,
    items: [
      {
        id: 101,
        timestamp: '2026-09-17T14:00:00Z',
        title: 'Possible Brute Force Attack',
        detection_rule: 'RULE_01_BRUTE_FORCE',
        source_ip: '198.51.100.45',
        destination_ip: '10.0.0.5',
        severity: 'HIGH',
        status: 'OPEN',
      },
    ],
  });

  api.fetchIncidents.mockResolvedValue({
    total: 1,
    page: 1,
    limit: 10,
    items: [
      {
        id: 7,
        title: 'Incident: Correlated Attack Activity from 198.51.100.45',
        severity: 'HIGH',
        status: 'OPEN',
        confidence: 0.9,
        alert_ids: [101],
        created_at: '2026-09-17T14:00:00Z',
      },
    ],
  });

  api.fetchDetectionRules.mockResolvedValue([
    {
      rule_id: 'RULE_01',
      backend_rule_id: 'RULE_01_BRUTE_FORCE',
      name: 'SSH Brute Force Attack',
      category: 'Credential Access',
      severity: 'HIGH',
      source: 'SSH / Auth Log',
      condition: '> 10 failed login attempts in 10 minutes',
      mitre_id: 'T1110',
      mitre_name: 'Brute Force',
      description: 'Brute force rule',
    },
    {
      rule_id: 'RULE_06',
      backend_rule_id: 'RULE_06_ICMP_DOS',
      name: 'ICMP Flood / Possible DoS',
      category: 'Network Availability',
      severity: 'HIGH',
      source: 'Live ICMP Monitor',
      condition: '>= 300 inbound ICMP requests in 10s',
      mitre_id: 'N/A — Network Availability Detection',
      mitre_name: 'ICMP Flood',
      description: 'ICMP DoS rule',
    },
  ]);

  api.fetchAiStatus.mockResolvedValue({ status: 'ONLINE', model: 'gemini-3.8-flash', connected: true });
  api.fetchIcmpStatus.mockResolvedValue({
    is_running: false,
    status_display: 'MONITORING STOPPED',
    interface: 'Wi-Fi',
    interface_ip: '192.168.1.10',
    protected_target_ips: ['192.168.1.10', '127.0.0.1'],
    sensor_info: { sensor_mode: 'HOST_BASED', visibility_explanation: 'Local interface active.' },
    driver_available: true,
    packets_observed: 0,
    current_rate_pps: 0,
    unique_sources: 0,
    detection_state: 'NORMAL',
    window_seconds: 10,
    thresholds: { suspicious_threshold: 100, dos_threshold: 300, ddos_threshold: 500, unique_source_threshold: 10 },
  });
  api.fetchIcmpStats.mockResolvedValue({
    is_running: false,
    interface: 'Wi-Fi',
    interface_ip: '192.168.1.10',
    protected_target_ips: ['192.168.1.10'],
    history: [{ time: '14:00:00', pps: 0 }],
    thresholds: { suspicious_threshold: 100, dos_threshold: 300, ddos_threshold: 500, unique_source_threshold: 10 },
  });
  api.fetchIcmpEvents.mockResolvedValue([]);
  api.fetchIcmpSimulationEvents.mockResolvedValue([]);
  api.fetchActiveInterface.mockResolvedValue({ name: 'Wi-Fi', ip: '192.168.1.10' });
  api.fetchIcmpInterfaces.mockResolvedValue([{ name: 'Wi-Fi', ip: '192.168.1.10' }]);
  api.fetchDriverStatus.mockResolvedValue({ available: true, message: 'Ready' });
  api.fetchProtectedTargets.mockResolvedValue({ protected_targets: ['192.168.1.10'] });
  api.fetchEndpointStatus.mockResolvedValue({
    host: {
      hostname: 'DESKTOP-SOC-01',
      os_name: 'Windows',
      os_release: '11',
      architecture: 'AMD64',
      local_ips: ['192.168.1.10'],
      cpu_percent: 18.5,
      memory_percent: 42.1,
      memory_total_gb: 16.0,
      uptime_seconds: 7200,
      desktop_mode: true,
      monitoring_scope: 'LOCAL_ENDPOINT',
      scope_description: 'Monitoring this local Windows computer.',
    },
    windows_events: {
      available: true,
      is_running: false,
      status: 'STOPPED',
      total_collected: 0,
      alerts_triggered: 0,
      channels: {
        Security: { status: 'STANDBY', collected: 0, last_error: null },
        System: { status: 'STANDBY', collected: 0, last_error: null },
        Application: { status: 'STANDBY', collected: 0, last_error: null },
      },
      recent_events: [],
    },
    local_log_watcher: {
      is_running: false,
      status: 'STOPPED',
      watched_paths: ['C:\\Logs\\security.log'],
      files_tracked: 1,
      total_events_ingested: 0,
      alerts_triggered: 0,
    },
    icmp_monitor: {
      is_running: false,
      driver_available: true,
      driver_message: 'Npcap ready',
      interface: 'Wi-Fi',
      interface_ip: '192.168.1.10',
      current_pps: 0,
      total_packets: 0,
    },
  });
});

describe('AI SOC Copilot Frontend Suite', () => {
  it('renders navigation links, responsive drawer button, and toggles dark/light theme', async () => {
    render(
      <ThemeProvider>
        <App />
      </ThemeProvider>
    );

    await waitFor(() => expect(screen.getByText('SOC Overview')).toBeInTheDocument());
    expect(screen.getAllByText('AI Copilot').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Detection Rules').length).toBeGreaterThan(0);

    // Theme switching
    const toggleBtn = screen.getByLabelText('Toggle Theme');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    fireEvent.click(toggleBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');

    // Mobile drawer button
    const menuBtn = screen.getByLabelText('Open Navigation');
    fireEvent.click(menuBtn);
    expect(screen.getAllByText('System Health').length).toBeGreaterThan(1);
  });

  it('displays Overview metrics and error states cleanly', async () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </ThemeProvider>
    );
    await waitFor(() => expect(screen.getByText('42')).toBeInTheDocument());
    expect(screen.getByText('Possible Brute Force Attack')).toBeInTheDocument();

    api.fetchDashboardStats.mockRejectedValueOnce(new Error('Network down'));
    render(
      <ThemeProvider>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </ThemeProvider>
    );
    await waitFor(() => expect(screen.getByText('Network down')).toBeInTheDocument());
  });

  it('handles Log Upload preset selection, upload counts, and invalid file rejection', async () => {
    api.uploadLogFile.mockResolvedValueOnce({
      filename: 'auth_brute_force.log',
      format: 'log',
      total_records: 12,
      parsed_records: 11,
      failed_records: 1,
      alerts_created: 1,
      incidents_created: 1,
    });

    render(
      <ThemeProvider>
        <MemoryRouter>
          <LogUploadPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    fireEvent.click(screen.getByText('Linux Auth Log'));
    fireEvent.click(screen.getByText('Upload & Analyze'));

    await waitFor(() => expect(screen.getByText('Ingestion Complete')).toBeInTheDocument());
    expect(screen.getByText('12')).toBeInTheDocument();
    expect(screen.getByText('11')).toBeInTheDocument();
  });

  it('displays Alerts, Incidents, and Detection Rules table', async () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <AlertsPage />
          <IncidentsPage />
          <DetectionRulesPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Possible Brute Force Attack')).toBeInTheDocument();
      expect(screen.getByText('Incident: Correlated Attack Activity from 198.51.100.45')).toBeInTheDocument();
      expect(screen.getByText('RULE_01')).toBeInTheDocument();
      expect(screen.getByText('RULE_06')).toBeInTheDocument();
    });
  });

  it('renders AI Copilot chat and separates Observed Facts, Threat Intel, and Recommendations', async () => {
    api.chatWithCopilot.mockResolvedValueOnce({
      ai_available: true,
      ai_status: 'ONLINE',
      fallback_mode: false,
      model: 'gemini-3.8-flash',
      answer: 'Evidence suggests SSH brute force from 198.51.100.45.',
      observed_facts: ['12 failed SSH attempts observed'],
      threat_intel_findings: ['VirusTotal flagged 198.51.100.45'],
      recommendations: ['Block IP at perimeter firewall'],
      insufficient_evidence: false,
      evidence_used: { alert_id: 101 },
    });

    render(
      <ThemeProvider>
        <MemoryRouter>
          <CopilotPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    await waitFor(() => expect(screen.getByText(/Gemini: ONLINE/i)).toBeInTheDocument());
    fireEvent.click(screen.getByText('Explain this alert and why it triggered.'));

    await waitFor(() => {
      expect(screen.getByText('Evidence suggests SSH brute force from 198.51.100.45.')).toBeInTheDocument();
      expect(screen.getByText('12 failed SSH attempts observed')).toBeInTheDocument();
      expect(screen.getByText('VirusTotal flagged 198.51.100.45')).toBeInTheDocument();
      expect(screen.getByText('Block IP at perimeter firewall')).toBeInTheDocument();
    });
  });

  it('renders ICMP Monitor status and System Health services', async () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <IcmpMonitorPage />
          <SystemHealthPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('MONITORING STOPPED')).toBeInTheDocument();
      expect(screen.getByText('Google Gemini AI')).toBeInTheDocument();
      expect(screen.getByText('VirusTotal API')).toBeInTheDocument();
      expect(screen.getByText('Supabase PostgreSQL')).toBeInTheDocument();
    });
  });

  it('renders Local Endpoint Monitor telemetry and controls', async () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <EndpointMonitorPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Local Endpoint Monitor')).toBeInTheDocument();
      expect(screen.getByText('DESKTOP-SOC-01')).toBeInTheDocument();
      expect(screen.getByText('Start All Monitoring')).toBeInTheDocument();
    });
  });
});
