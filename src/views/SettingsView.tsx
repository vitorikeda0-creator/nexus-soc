import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  Clock,
  Cpu,
  Database,
  Info,
  Lock,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  XCircle,
} from 'lucide-react';
import { useMonitoringPreferences } from '../context/PreferencesContext';
import {
  fetchSystemDiagnostics,
  getActiveDataProviderMode,
} from '../services/socService';
import type {
  RefreshIntervalSeconds,
  SystemDiagnosticsApiResponse,
  TimeRangeOption,
  TimestampFormatOption,
  TimezoneDisplayMode,
} from '../types/soc';
import { getConnectionPresentation } from '../utils/connectionStatus';
import { VALID_REFRESH_INTERVALS } from '../utils/settingsStorage';
import {
  formatDisplayTimestamp,
  getTimezoneShortLabel,
} from '../utils/timestampFormatter';

interface SettingsViewProps {
  refreshSignal?: number;
  onApplyDefaultTimeRange: (range: TimeRangeOption) => void;
}

const PREVIEW_SAMPLE_ISO = '2026-11-23T14:23:48.963+00:00';

function getIntegrationBadgeClasses(
  isChecking: boolean,
  isHealthy: boolean,
): string {
  if (isChecking) {
    return 'border-[#26352e] bg-[#161f1c] text-[#b4c0bb]';
  }
  return isHealthy
    ? 'border-[#1d4c34] bg-[#0f291c] text-emerald-300'
    : 'border-[#4b2126] bg-[#281518] text-red-300';
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  refreshSignal = 0,
  onApplyDefaultTimeRange,
}) => {
  const { preferences, updatePreferences, restoreDefaults } =
    useMonitoringPreferences();

  const [diagnostics, setDiagnostics] =
    useState<SystemDiagnosticsApiResponse | null>(null);
  const [isRunningDiagnostics, setIsRunningDiagnostics] =
    useState<boolean>(true);
  const [restoreFeedback, setRestoreFeedback] = useState<boolean>(false);
  const diagRequestIdRef = useRef(0);
  const diagControllerRef = useRef<AbortController | null>(null);

  const handleRunDiagnostics = useCallback(async () => {
    diagControllerRef.current?.abort();
    const controller = new AbortController();
    diagControllerRef.current = controller;
    const reqId = ++diagRequestIdRef.current;

    setIsRunningDiagnostics(true);
    try {
      const result = await fetchSystemDiagnostics(controller.signal);
      if (reqId !== diagRequestIdRef.current || controller.signal.aborted) {
        return;
      }
      setDiagnostics(result);
    } catch {
      // Aborted diagnostic checks are superseded by newer runs.
    } finally {
      if (reqId === diagRequestIdRef.current) {
        setIsRunningDiagnostics(false);
      }
    }
  }, []);

  useEffect(() => {
    void handleRunDiagnostics();
    return () => {
      diagControllerRef.current?.abort();
    };
  }, [handleRunDiagnostics, refreshSignal]);

  const handleRestoreDefaults = () => {
    const defaults = restoreDefaults();
    onApplyDefaultTimeRange(defaults.defaultTimeRange);
    setRestoreFeedback(true);
    window.setTimeout(() => setRestoreFeedback(false), 2500);
  };

  const managerConn = diagnostics?.wazuhManager.connection;
  const indexerConn = diagnostics?.wazuhIndexer.connection;
  const managerPres = managerConn
    ? getConnectionPresentation(managerConn, 'manager')
    : { dotClass: 'bg-zinc-500', subtitle: 'Checking...' };
  const indexerPres = indexerConn
    ? getConnectionPresentation(indexerConn, 'indexer')
    : { dotClass: 'bg-zinc-500', subtitle: 'Checking...' };

  const sec = diagnostics?.securityChecks;
  const isDemoMode =
    diagnostics?.dataMode === 'demo' || getActiveDataProviderMode() === 'demo';

  const demoBadgeClasses = 'border-[#214866] bg-[#13293a] text-sky-300';

  return (
    <div className="space-y-4">
      {/* Section 1: System Integrations & Read-Only Diagnostics */}
      <section aria-label="System Integrations" className="soc-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5">
            <Activity className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
            <div>
              <h2 className="text-[15px] font-semibold text-white">
                {isDemoMode
                  ? 'Data Source & Demonstration Runtime'
                  : 'System Integrations & Diagnostics'}
              </h2>
              <p className="text-[11.5px] text-[#7f8e88]">
                {isDemoMode
                  ? 'Standalone browser Demo Mode backed by a deterministic 30-day Wazuh-schema dataset representing the original VirtualBox lab'
                  : 'Independent read-only connectivity verification across NEXUS SOC Backend, Wazuh Manager, and Wazuh Indexer'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleRunDiagnostics()}
            disabled={isRunningDiagnostics}
            className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#245940] bg-[#163a29] px-3.5 text-[12px] font-medium text-white hover:bg-[#1b4632] disabled:opacity-55 transition-colors"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 text-emerald-300 ${isRunningDiagnostics ? 'animate-spin' : ''}`}
            />
            <span>
              {isRunningDiagnostics
                ? isDemoMode
                  ? 'Refreshing...'
                  : 'Running Diagnostics...'
                : isDemoMode
                  ? 'Refresh Status'
                  : 'Run Diagnostics'}
            </span>
          </button>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3.5 lg:grid-cols-3">
          {/* Card 1: NEXUS SOC Backend (BFF) */}
          <div className="soc-card-inner flex flex-col justify-between p-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Cpu className="h-4 w-4 shrink-0 text-emerald-400" />
                  <h3 className="text-[13.5px] font-semibold text-white truncate">
                    {isDemoMode ? 'NEXUS SOC Runtime' : 'NEXUS SOC Backend'}
                  </h3>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[10.5px] font-medium ${
                    isDemoMode
                      ? demoBadgeClasses
                      : getIntegrationBadgeClasses(
                          isRunningDiagnostics && !diagnostics,
                          diagnostics?.backend.status === 'online',
                        )
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      isDemoMode
                        ? 'bg-sky-400'
                        : isRunningDiagnostics && !diagnostics
                          ? 'bg-zinc-400'
                          : diagnostics?.backend.status === 'online'
                            ? 'bg-emerald-400'
                            : 'bg-red-400'
                    }`}
                  />
                  <span>
                    {isDemoMode
                      ? 'Demo Mode'
                      : isRunningDiagnostics && !diagnostics
                        ? 'Checking'
                        : diagnostics?.backend.status === 'online'
                          ? 'Online'
                          : 'Unreachable'}
                  </span>
                </span>
              </div>

              <div className="mt-3 space-y-1.5 text-[12px]">
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">
                    {isDemoMode ? 'Execution Mode' : 'Service Address'}
                  </span>
                  <span className="font-mono text-[#e3ebe7] text-right">
                    {diagnostics?.backend.address ?? 'http://127.0.0.1:3001'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Runtime</span>
                  <span className="font-mono text-[#b4c0bb]">
                    {isDemoMode
                      ? (diagnostics?.backend.nodeVersion ?? 'Static SPA (In-Browser)')
                      : `Node.js ${diagnostics?.backend.nodeVersion ?? '—'}`}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Last Check</span>
                  <span className="font-mono text-[11px] text-[#98a6a0]">
                    {diagnostics
                      ? formatDisplayTimestamp(
                          diagnostics.backend.lastChecked,
                          preferences,
                        )
                      : '—'}
                  </span>
                </div>
              </div>
            </div>

            <p className="mt-3 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
              {isDemoMode
                ? 'Executes locally in the browser without BFF, Wazuh, virtual machines, or SSH tunnels.'
                : 'Loopback-only BFF proxy isolating Wazuh credentials and TLS keys from the browser.'}
            </p>
          </div>

          {/* Card 2: Wazuh Manager */}
          <div className="soc-card-inner flex flex-col justify-between p-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Server className="h-4 w-4 shrink-0 text-emerald-400" />
                  <h3 className="text-[13.5px] font-semibold text-white truncate">
                    Wazuh Manager
                  </h3>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[10.5px] font-medium ${
                    isDemoMode
                      ? demoBadgeClasses
                      : getIntegrationBadgeClasses(
                          isRunningDiagnostics && !diagnostics,
                          Boolean(managerConn?.connected),
                        )
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${managerPres.dotClass}`}
                  />
                  <span>{managerConn?.label ?? 'Checking'}</span>
                </span>
              </div>

              <div className="mt-3 space-y-1.5 text-[12px]">
                <div className="flex justify-between gap-3">
                  <span className="shrink-0 text-[#7f8e88]">
                    {isDemoMode ? 'Data Source' : 'Configured URL'}
                  </span>
                  <span
                    title={diagnostics?.wazuhManager.configuredUrl ?? 'Not set'}
                    className="min-w-0 text-right font-mono text-[#e3ebe7] [overflow-wrap:anywhere]"
                  >
                    {diagnostics?.wazuhManager.configuredUrl ?? 'Not set'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Latency</span>
                  <span className="font-mono text-[#b4c0bb]">
                    {isDemoMode
                      ? 'N/A (local)'
                      : diagnostics?.wazuhManager.latencyMs !== null &&
                          diagnostics?.wazuhManager.latencyMs !== undefined
                        ? `${diagnostics.wazuhManager.latencyMs} ms`
                        : '—'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">
                    {isDemoMode ? 'Simulated Agents' : 'Agents Reported'}
                  </span>
                  <span className="font-mono text-[#b4c0bb]">
                    {managerConn?.connected
                      ? `${diagnostics?.wazuhManager.agentSummary.active ?? 0} / ${diagnostics?.wazuhManager.agentSummary.total ?? 0} ${isDemoMode ? 'simulated' : 'active'}`
                      : '—'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Last Check</span>
                  <span className="font-mono text-[11px] text-[#98a6a0]">
                    {managerConn?.lastChecked
                      ? formatDisplayTimestamp(
                          managerConn.lastChecked,
                          preferences,
                        )
                      : '—'}
                  </span>
                </div>
              </div>
            </div>

            <p className="mt-3 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
              {managerConn?.detail ?? 'Awaiting diagnostic verification.'}
            </p>
          </div>

          {/* Card 3: Wazuh Indexer */}
          <div className="soc-card-inner flex flex-col justify-between p-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Database className="h-4 w-4 shrink-0 text-emerald-400" />
                  <h3 className="text-[13.5px] font-semibold text-white truncate">
                    Wazuh Indexer
                  </h3>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[10.5px] font-medium ${
                    isDemoMode
                      ? demoBadgeClasses
                      : getIntegrationBadgeClasses(
                          isRunningDiagnostics && !diagnostics,
                          Boolean(indexerConn?.connected),
                        )
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${indexerPres.dotClass}`}
                  />
                  <span>{indexerConn?.label ?? 'Checking'}</span>
                </span>
              </div>

              <div className="mt-3 space-y-1.5 text-[12px]">
                <div className="flex justify-between gap-3">
                  <span className="shrink-0 text-[#7f8e88]">
                    {isDemoMode ? 'Data Source' : 'Configured URL'}
                  </span>
                  <span
                    title={diagnostics?.wazuhIndexer.configuredUrl ?? 'Not set'}
                    className="min-w-0 text-right font-mono text-[#e3ebe7] [overflow-wrap:anywhere]"
                  >
                    {diagnostics?.wazuhIndexer.configuredUrl ?? 'Not set'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">
                    {isDemoMode ? 'Schema Pattern' : 'Index Pattern'}
                  </span>
                  <span className="font-mono text-emerald-300">
                    {diagnostics?.wazuhIndexer.indexPattern ?? '—'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Latency</span>
                  <span className="font-mono text-[#b4c0bb]">
                    {isDemoMode
                      ? 'N/A (local)'
                      : diagnostics?.wazuhIndexer.latencyMs !== null &&
                          diagnostics?.wazuhIndexer.latencyMs !== undefined
                        ? `${diagnostics.wazuhIndexer.latencyMs} ms`
                        : '—'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">
                    {isDemoMode ? 'Demo Alerts (30d)' : 'Indexed Alerts'}
                  </span>
                  <span className="font-mono text-[#b4c0bb]">
                    {diagnostics?.wazuhIndexer.indexedAlertsTotal !== null &&
                    diagnostics?.wazuhIndexer.indexedAlertsTotal !== undefined
                      ? diagnostics.wazuhIndexer.indexedAlertsTotal.toLocaleString(
                          'en-US',
                        )
                      : '—'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[#7f8e88]">Last Check</span>
                  <span className="font-mono text-[11px] text-[#98a6a0]">
                    {indexerConn?.lastChecked
                      ? formatDisplayTimestamp(
                          indexerConn.lastChecked,
                          preferences,
                        )
                      : '—'}
                  </span>
                </div>
              </div>
            </div>

            <p className="mt-3 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
              {indexerConn?.detail ?? 'Awaiting diagnostic verification.'}
            </p>
          </div>
        </div>
      </section>

      {/* Section 2: Monitoring Preferences */}
      <section aria-label="Monitoring Preferences" className="soc-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5">
            <SlidersHorizontal className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
            <div>
              <h2 className="text-[15px] font-semibold text-white">
                Monitoring Preferences
              </h2>
              <p className="text-[11.5px] text-[#7f8e88]">
                Stored locally in this browser (versioned schema v1) and applied
                across Overview, Alerts, Endpoints, Network, and Investigations
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {restoreFeedback && (
              <span className="text-[11.5px] font-medium text-emerald-400">
                Preferences restored
              </span>
            )}
            <button
              type="button"
              onClick={handleRestoreDefaults}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#25362f] bg-[#131c18] px-3 text-[12px] font-medium text-[#cfd9d5] hover:border-[#344d42] hover:text-white transition-colors"
            >
              <RotateCcw className="h-3.5 w-3.5 text-emerald-400" />
              <span>Restore Defaults</span>
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-12">
          {/* Auto Refresh Toggle & Interval */}
          <div className="soc-card-inner p-3.5 space-y-3 xl:col-span-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <span className="block text-[13px] font-semibold text-white">
                  Automatic Refresh
                </span>
                <span className="block text-[11px] text-[#7f8e88]">
                  Refreshes active view without overlapping requests
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={preferences.autoRefreshEnabled}
                aria-label="Toggle automatic refresh"
                onClick={() =>
                  updatePreferences({
                    autoRefreshEnabled: !preferences.autoRefreshEnabled,
                  })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                  preferences.autoRefreshEnabled
                    ? 'border-emerald-500/60 bg-emerald-600/80'
                    : 'border-[#2b3c35] bg-[#101714]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                    preferences.autoRefreshEnabled
                      ? 'translate-x-5'
                      : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div>
              <label
                htmlFor="pref-refresh-interval"
                className="block text-[11.5px] font-medium text-[#8a9993]"
              >
                Refresh Interval
              </label>
              <div className="relative mt-1">
                <select
                  id="pref-refresh-interval"
                  name="refreshIntervalSeconds"
                  value={preferences.refreshIntervalSeconds}
                  disabled={!preferences.autoRefreshEnabled}
                  onChange={(e) =>
                    updatePreferences({
                      refreshIntervalSeconds: Number(
                        e.target.value,
                      ) as RefreshIntervalSeconds,
                    })
                  }
                  className="soc-select text-white disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {VALID_REFRESH_INTERVALS.map((secOption) => (
                    <option key={secOption} value={secOption}>
                      Every {secOption} seconds
                    </option>
                  ))}
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>
          </div>

          {/* Default Monitoring Period */}
          <div className="soc-card-inner p-3.5 space-y-2.5 xl:col-span-3">
            <div>
              <label
                htmlFor="pref-default-range"
                className="block text-[13px] font-semibold text-white"
              >
                Default Monitoring Period
              </label>
              <span className="block text-[11px] text-[#7f8e88]">
                Applied on startup and synced with the global time selector
              </span>
            </div>
            <div className="relative">
              <select
                id="pref-default-range"
                name="defaultTimeRange"
                value={preferences.defaultTimeRange}
                onChange={(e) => {
                  const nextRange = e.target.value as TimeRangeOption;
                  updatePreferences({ defaultTimeRange: nextRange });
                  onApplyDefaultTimeRange(nextRange);
                }}
                className="soc-select text-white"
              >
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
              </select>
              <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
            </div>
          </div>

          {/* Timestamp Format & Timezone */}
          <div className="soc-card-inner p-3.5 space-y-2.5 md:col-span-2 xl:col-span-6">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
              <div className="sm:col-span-5">
                <label
                  htmlFor="pref-ts-format"
                  className="block text-[11.5px] font-medium text-[#8a9993]"
                >
                  Timestamp Format
                </label>
                <div className="relative mt-1">
                  <select
                    id="pref-ts-format"
                    name="timestampFormat"
                    value={preferences.timestampFormat}
                    onChange={(e) =>
                      updatePreferences({
                        timestampFormat: e.target.value as TimestampFormatOption,
                      })
                    }
                    className="soc-select text-[12px] text-white"
                  >
                    <option value="locale-short">DD/MM/YYYY HH:mm:ss</option>
                    <option value="iso-24h">YYYY-MM-DD HH:mm:ss</option>
                    <option value="iso-8601">ISO 8601</option>
                  </select>
                  <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
                </div>
              </div>

              <div className="sm:col-span-7">
                <label
                  htmlFor="pref-tz-mode"
                  className="block text-[11.5px] font-medium text-[#8a9993]"
                >
                  Time Display
                </label>
                <div className="relative mt-1">
                  <select
                    id="pref-tz-mode"
                    name="timezoneMode"
                    value={preferences.timezoneMode}
                    onChange={(e) =>
                      updatePreferences({
                        timezoneMode: e.target.value as TimezoneDisplayMode,
                      })
                    }
                    className="soc-select text-[12px] text-white"
                  >
                    <option value="America/Sao_Paulo">
                      America/Sao_Paulo — BRT (UTC-3)
                    </option>
                    <option value="utc">
                      UTC — Coordinated Universal Time
                    </option>
                  </select>
                  <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 rounded border border-[#1d2a24] bg-[#0c1210] px-2.5 py-1.5 text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-[#7f8e88]">
                <Clock className="h-3 w-3 text-emerald-400" />
                Preview ({getTimezoneShortLabel(preferences.timezoneMode)})
              </span>
              <span className="font-mono text-emerald-300 tabular-nums">
                {formatDisplayTimestamp(PREVIEW_SAMPLE_ISO, preferences)}
              </span>
            </div>
          </div>
        </div>

        <p className="mt-3 text-[11px] text-[#7a8a84]">
          Restore Defaults resets only monitoring preferences and preserves all
          local investigations and analyst notes.
        </p>
      </section>

      {/* Row 3: Security Information + About NEXUS SOC */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Security Information (Read-Only) */}
        <section
          aria-label="Security Architecture Information"
          className="soc-card p-4 sm:p-5 xl:col-span-7"
        >
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
            <div>
              <h2 className="text-[15px] font-semibold text-white">
                Security Information (Read-Only)
              </h2>
              <p className="text-[11.5px] text-[#7f8e88]">
                Active runtime posture and architectural security boundaries
              </p>
            </div>
          </div>

          <div className="mt-3.5 space-y-2.5">
            {(isDemoMode
              ? [
                  {
                    title: 'Zero External Network Connections (Demo Mode)',
                    description:
                      'This public portfolio edition runs entirely in the browser using a local deterministic 30-day dataset. No requests are sent to Wazuh Manager, Wazuh Indexer, BFF, or private lab addresses.',
                    verified: true,
                    badgeLabel: 'Browser Local Only',
                  },
                  {
                    title: 'Zero Credentials or Certificates in Frontend',
                    description:
                      'No real passwords, JWT tokens, private keys, or lab TLS certificates are bundled or required. Live Wazuh authentication remains isolated to the local backend (server/) when explicitly run with VITE_SOC_DATA_MODE=live.',
                    verified: true,
                    badgeLabel: 'Frontend Isolated',
                  },
                  {
                    title: 'Consistent Monitored-Host Scope (Excludes Manager #000)',
                    description:
                      'The local dataset engine reuses the same isomorphic domain rules (src/domain/) as the real Wazuh backend, excluding manager agent ID #000 across Overview, Alerts, Endpoints, and Network.',
                    verified: true,
                    badgeLabel: 'Shared Domain Rules',
                  },
                  {
                    title: 'Isolated Demo Browser Storage',
                    description:
                      'Demo investigations, temporal dataset anchor, and UI preferences are persisted locally in versioned browser storage keys separated from live-mode storage and are not synchronized across computers.',
                    verified: true,
                    badgeLabel: 'Isolated Storage v1',
                  },
                  {
                    title: 'Original Lab Security Architecture Preserved',
                    description:
                      'The real Wazuh integration backend (strict TLS rejectUnauthorized: true, loopback-only BFF, read-only wazuh-alerts-* queries over SSH tunnel) is preserved in the repository for local lab execution.',
                    verified: true,
                    badgeLabel: 'Reference Preserved',
                  },
                ]
              : [
                  {
                    title: 'HTTPS Certificate Validation',
                    description:
                      'Wazuh Manager and Indexer requests require HTTPS with strict TLS validation (rejectUnauthorized: true) using public certificates in ./certs/. Global TLS bypass is blocked.',
                    verified: Boolean(
                      sec?.globalTlsBypassDisabled &&
                        sec?.managerTlsConfigured &&
                        sec?.indexerTlsConfigured,
                    ),
                    badgeLabel:
                      sec?.globalTlsBypassDisabled &&
                      sec?.managerTlsConfigured &&
                      sec?.indexerTlsConfigured
                        ? 'Verified'
                        : 'Partial / Unverified',
                  },
                  {
                    title: 'Restricted Wazuh Integration & Monitored Agent Scope',
                    description:
                      'Backend queries use read-only Manager API permissions (agents summary/list) and read-only Indexer search restricted strictly to wazuh-alerts-*. Operational modules (Overview, Alerts, Endpoints, Network) exclude manager-generated events from agent ID #000 for consistent host telemetry.',
                    verified: Boolean(sec?.indexerPatternRestricted),
                    badgeLabel: sec?.indexerPatternRestricted
                      ? 'Pattern Verified'
                      : 'Unverified',
                  },
                  {
                    title: 'Backend-Only Credential Handling',
                    description:
                      'Credentials, JWTs, and TLS CA settings reside exclusively in backend environment configuration (.env) and are never exposed to the browser bundle or frontend storage.',
                    verified: Boolean(sec?.loopbackOnlyBff),
                    badgeLabel: sec?.loopbackOnlyBff
                      ? 'Loopback BFF Verified'
                      : 'Unverified',
                  },
                  {
                    title: 'SSH Tunnel Dependency (Wazuh Indexer)',
                    description:
                      'Indexer searches connect to 127.0.0.1:19200 over an externally established SSH tunnel rather than exposing OpenSearch ports to external networks.',
                    verified: Boolean(indexerConn?.connected),
                    badgeLabel: indexerConn?.connected
                      ? 'Tunnel Reachable'
                      : 'Tunnel Unverified',
                  },
                  {
                    title: 'Local Browser Storage (Investigations & Preferences)',
                    description:
                      'Investigations, alert references, analyst notes, and UI preferences are persisted locally in browser localStorage and are not synchronized across computers.',
                    verified: true,
                    badgeLabel: 'Browser Local Only',
                  },
                ]
            ).map((item) => (
              <div
                key={item.title}
                className="soc-card-inner flex flex-col gap-2 p-3 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <Lock className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <h3 className="text-[13px] font-semibold text-white">
                      {item.title}
                    </h3>
                  </div>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-[#9aa8a2]">
                    {item.description}
                  </p>
                </div>

                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10.5px] font-medium ${
                    item.verified
                      ? 'border-[#1d4c34] bg-[#0f291c] text-emerald-300'
                      : 'border-[#5b3d17] bg-[#2a1d0f] text-amber-300'
                  }`}
                >
                  {item.verified ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <XCircle className="h-3 w-3" />
                  )}
                  <span>{item.badgeLabel}</span>
                </span>
              </div>
            ))}
          </div>

          <div className="mt-3 rounded-lg border border-[#24342d] bg-[#0d1411] p-3 text-[11.5px] text-[#98a6a0]">
            <strong className="font-semibold text-[#d8e1dd]">
              Access Control Scope:
            </strong>{' '}
            {isDemoMode
              ? 'Public Demo Mode is read-only against a local deterministic dataset with no backend credentials or external access. In Live Mode, access relies on local workstation execution and loopback-only BFF binding (127.0.0.1).'
              : 'NEXUS SOC does not implement user authentication or enterprise RBAC in the web UI. Access relies on local workstation execution and loopback-only BFF binding (127.0.0.1).'}
          </div>
        </section>

        {/* About NEXUS SOC */}
        <section
          aria-label="About NEXUS SOC"
          className="soc-card flex flex-col justify-between p-4 sm:p-5 xl:col-span-5"
        >
          <div>
            <div className="flex items-start gap-2.5">
              <Info className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
              <div>
                <h2 className="text-[15px] font-semibold text-white">
                  About NEXUS SOC
                </h2>
                <p className="text-[11.5px] text-[#7f8e88]">
                  Platform metadata, lab architecture, and technology stack
                </p>
              </div>
            </div>

            <div className="soc-card-inner mt-3.5 p-3.5 text-[12px]">
              <div className="flex justify-between gap-2 border-b border-[#18231e] py-1.5">
                <span className="text-[#7f8e88]">Application</span>
                <span className="font-semibold text-white">NEXUS SOC</span>
              </div>
              <div className="flex justify-between gap-2 border-b border-[#18231e] py-1.5">
                <span className="text-[#7f8e88]">Version</span>
                <span className="font-mono text-emerald-300">
                  {diagnostics?.backend.appVersion
                    ? `v${diagnostics.backend.appVersion}`
                    : 'Not reported'}
                </span>
              </div>
              <div className="flex justify-between gap-2 border-b border-[#18231e] py-1.5">
                <span className="text-[#7f8e88]">
                  {isDemoMode ? 'Execution Mode' : 'Wazuh Integration'}
                </span>
                <span className="text-right text-[#e3ebe7]">
                  {isDemoMode
                    ? 'Demo Mode · Local Deterministic Dataset'
                    : 'Manager REST API (:55000) & Indexer (:19200)'}
                </span>
              </div>
              <div className="flex justify-between gap-2 py-1.5">
                <span className="text-[#7f8e88]">
                  {isDemoMode ? 'Reference Lab' : 'Lab Environment'}
                </span>
                <span className="text-right font-mono text-[11.5px] text-[#cfd9d5]">
                  VirtualBox Host-Only (192.168.56.0/24)
                </span>
              </div>
            </div>

            <div className="soc-card-inner mt-3 p-3.5">
              <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#7f8e88]">
                Project Purpose
              </h3>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#a6b4ae]">
                Academic Security Operations Center (SOC) platform providing
                real-time visibility over Wazuh-monitored Windows endpoints
                (NEXUS-WS01, NEXUS-WIN01, NEXUS-WIN02), alert triage, network
                topology documentation, and manual incident investigations.
              </p>
            </div>

            <div className="soc-card-inner mt-3 p-3.5">
              <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#7f8e88]">
                Technologies Used
              </h3>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {[
                  'React 18',
                  'TypeScript',
                  'Vite',
                  'Tailwind CSS',
                  'Lucide React',
                  'Node.js BFF',
                  'Wazuh REST API',
                  'OpenSearch / Wazuh Indexer',
                ].map((tech) => (
                  <span
                    key={tech}
                    className="rounded border border-[#24342d] bg-[#101714] px-2.5 py-0.5 font-mono text-[11px] text-[#cfd9d5]"
                  >
                    {tech}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
