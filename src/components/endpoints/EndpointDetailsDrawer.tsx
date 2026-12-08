import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  Bell,
  Clock,
  Cpu,
  Layers,
  Monitor,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { NEXUS_SEVERITY_RANGES } from '../../config/severityClassification';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import { fetchEndpointAlerts } from '../../services/socService';
import type {
  EndpointAlertsApiResponse,
  MonitoredEndpointDetail,
  SeverityLevel,
  TimeRangeOption,
  WazuhAgentConnectionStatus,
} from '../../types/soc';
import { formatDisplayTimestamp } from '../../utils/timestampFormatter';

interface EndpointDetailsDrawerProps {
  endpoint: MonitoredEndpointDetail | null;
  timeRange: TimeRangeOption;
  isDemoMode?: boolean;
  onClose: () => void;
  onViewAllAlertsForAgent: (agentName: string) => void;
}

const CONNECTION_STATUS_BADGE: Record<
  WazuhAgentConnectionStatus,
  { label: string; dotClass: string; classes: string }
> = {
  active: {
    label: 'Active (Agent)',
    dotClass: 'bg-emerald-400',
    classes: 'bg-[#0f291c] border-[#1d4c34] text-emerald-300',
  },
  disconnected: {
    label: 'Disconnected',
    dotClass: 'bg-red-400',
    classes: 'bg-[#281518] border-[#4b2126] text-red-300',
  },
  pending: {
    label: 'Pending',
    dotClass: 'bg-amber-400',
    classes: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  },
  never_connected: {
    label: 'Never Connected',
    dotClass: 'bg-zinc-500',
    classes: 'bg-[#121916] border-[#26342e] text-[#a3b0ab]',
  },
};

const SEVERITY_BADGE_STYLES: Record<
  SeverityLevel,
  { label: string; classes: string; boxClasses: string; valueClass: string }
> = {
  critical: {
    label: 'Critical',
    classes: 'bg-[#31171a] border-[#5b2429] text-red-300',
    boxClasses: 'border-[#5c252a] bg-[#241316]',
    valueClass: 'text-red-400',
  },
  high: {
    label: 'High',
    classes: 'bg-[#322211] border-[#5b3d17] text-amber-300',
    boxClasses: 'border-[#5d421a] bg-[#241b10]',
    valueClass: 'text-amber-400',
  },
  medium: {
    label: 'Medium',
    classes: 'bg-[#13293a] border-[#214866] text-sky-300',
    boxClasses: 'border-[#214866] bg-[#10202d]',
    valueClass: 'text-sky-400',
  },
  low: {
    label: 'Low',
    classes: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
    boxClasses: 'border-[#20543b] bg-[#0f241a]',
    valueClass: 'text-emerald-400',
  },
};

const TIME_RANGE_LABELS: Record<TimeRangeOption, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

interface DetailRowProps {
  label: string;
  value: string | number | null | undefined;
  mono?: boolean;
}

const DetailRow: React.FC<DetailRowProps> = ({
  label,
  value,
  mono = false,
}) => {
  if (value === null || value === undefined || value === '') {
    return null;
  }

  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4 py-1.5 border-b border-[#18231e] last:border-b-0">
      <span className="text-[11.5px] text-[#7f8e88] shrink-0">{label}</span>
      <span
        className={`text-[12.5px] text-[#e3ebe7] sm:text-right [overflow-wrap:anywhere] ${mono ? 'font-mono' : 'font-medium'
          }`}
      >
        {value}
      </span>
    </div>
  );
};

export const EndpointDetailsDrawer: React.FC<EndpointDetailsDrawerProps> = ({
  endpoint,
  timeRange,
  isDemoMode = false,
  onClose,
  onViewAllAlertsForAgent,
}) => {
  const { preferences } = useMonitoringPreferences();
  const [alertSnapshot, setAlertSnapshot] =
    useState<EndpointAlertsApiResponse | null>(null);
  const [isLoadingAlerts, setIsLoadingAlerts] = useState<boolean>(false);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const loadEndpointAlerts = useCallback(async () => {
    if (!endpoint) return;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const reqId = ++requestIdRef.current;

    setIsLoadingAlerts(true);
    try {
      const response = await fetchEndpointAlerts(
        endpoint.id,
        timeRange,
        controller.signal,
      );
      if (reqId !== requestIdRef.current || controller.signal.aborted) {
        return;
      }
      setAlertSnapshot(response);
    } catch {
      // Aborted requests are intentionally ignored so newer responses win.
    } finally {
      if (reqId === requestIdRef.current) {
        setIsLoadingAlerts(false);
      }
    }
  }, [endpoint, timeRange]);

  useEffect(() => {
    if (!endpoint) {
      abortControllerRef.current?.abort();
      setAlertSnapshot(null);
      return;
    }
    void loadEndpointAlerts();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [endpoint, loadEndpointAlerts]);

  useEffect(() => {
    if (!endpoint) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [endpoint, onClose]);

  if (!endpoint) {
    return null;
  }

  const rawStatusBadge = CONNECTION_STATUS_BADGE[endpoint.status];
  const statusBadge =
    isDemoMode && endpoint.status === 'active'
      ? { ...rawStatusBadge, label: 'Active (Demo)' }
      : rawStatusBadge;
  const isSynced = endpoint.groupConfigStatus === 'synced';
  const indexerConnected = alertSnapshot?.indexerConnection.connected ?? false;
  const severitySummary = alertSnapshot?.severitySummary;
  const recentAlerts = alertSnapshot?.recentAlerts ?? [];

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="endpoint-drawer-title"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/70 backdrop-blur-[2px] transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Right Slide-over Panel */}
      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#1f2d27] bg-[#0b110e] text-[#eef2f0] shadow-2xl">
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1b2722] bg-[#0e1512] px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusBadge.classes}`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${statusBadge.dotClass}`}
                />
                <span>{statusBadge.label}</span>
              </span>

              <span
                className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${isSynced
                    ? 'border-[#1d4c34] bg-[#0f291c] text-emerald-300'
                    : 'border-[#26342e] bg-[#141d19] text-[#a3b0ab]'
                  }`}
              >
                Config: {endpoint.groupConfigStatus}
              </span>

              <span className="inline-flex items-center rounded-md border border-[#24332c] bg-[#141d19] px-2 py-0.5 font-mono text-[11px] text-[#b4c0bb]">
                Agent #{endpoint.id}
              </span>
            </div>

            <h2
              id="endpoint-drawer-title"
              className="mt-2.5 text-[17px] font-bold text-white leading-snug"
            >
              {endpoint.name}
            </h2>
            <p className="mt-0.5 font-mono text-[12px] text-[#8a9993]">
              {endpoint.ip ?? 'IP not reported'} · {endpoint.os.displayName}
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close endpoint inspection drawer"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#1f2d27] bg-[#121a16] text-[#8f9e98] hover:border-[#2e4239] hover:text-white transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {/* Device & Operating System Identification */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider text-emerald-400">
              <Monitor className="h-3.5 w-3.5" />
              <span>Device &amp; Operating System</span>
            </div>
            <div className="mt-2.5">
              <DetailRow label="Endpoint Name" value={endpoint.name} mono />
              <DetailRow
                label="Reported IP Address"
                value={endpoint.ip ?? 'Not reported by agent'}
                mono
              />
              {endpoint.registerIp && (
                <DetailRow
                  label="Registration IP"
                  value={endpoint.registerIp}
                  mono
                />
              )}
              <DetailRow
                label="Operating System"
                value={endpoint.os.displayName}
              />
              <DetailRow
                label="OS Version"
                value={endpoint.os.version ?? 'Not reported'}
                mono
              />
              <DetailRow label="OS Build" value={endpoint.os.build} mono />
              <DetailRow
                label="Architecture"
                value={endpoint.os.arch ?? 'Not reported'}
                mono
              />
              <DetailRow
                label="Platform"
                value={endpoint.os.platform}
                mono
              />
            </div>
          </section>

          {/* Wazuh Agent Telemetry, Sync & Communication */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Wazuh Agent &amp; Synchronization</span>
            </div>
            <div className="mt-2.5">
              <DetailRow label="Agent ID" value={`#${endpoint.id}`} mono />
              <DetailRow
                label="Agent Version"
                value={endpoint.version ?? 'Not reported'}
                mono
              />
              <DetailRow
                label="Connection Status"
                value={statusBadge.label}
              />
              <DetailRow
                label="Configuration Sync"
                value={endpoint.groupConfigStatus}
                mono
              />
              <DetailRow
                label="Last Keep-Alive"
                value={
                  endpoint.rawLastKeepAlive || endpoint.lastKeepAlive
                    ? formatDisplayTimestamp(
                      endpoint.rawLastKeepAlive ?? endpoint.lastKeepAlive,
                      preferences,
                    )
                    : 'No keep-alive recorded'
                }
                mono
              />
              <DetailRow
                label="Registered Date"
                value={
                  endpoint.rawDateAdd || endpoint.dateAdd
                    ? formatDisplayTimestamp(
                      endpoint.rawDateAdd ?? endpoint.dateAdd,
                      preferences,
                    )
                    : 'Not reported'
                }
                mono
              />
              <DetailRow
                label="Wazuh Manager Host"
                value={endpoint.manager}
                mono
              />
              <DetailRow
                label="Cluster Node"
                value={endpoint.nodeName}
                mono
              />
              <DetailRow
                label="Config Checksum"
                value={endpoint.configSum}
                mono
              />
            </div>

            <p className="mt-2.5 border-t border-[#18231e] pt-2 text-[11px] text-[#7a8a84]">
              {isDemoMode
                ? 'Simulated agent status and synchronization metadata from the local demo dataset.'
                : 'Active agent status indicates recent Wazuh keep-alive communication and does not verify complete operating system or local service health.'}
            </p>
          </section>

          {/* Agent Groups */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider text-emerald-400">
              <Layers className="h-3.5 w-3.5" />
              <span>Agent Groups</span>
            </div>
            {endpoint.groups.length > 0 ? (
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {endpoint.groups.map((grp) => (
                  <span
                    key={grp}
                    className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11.5px] font-medium text-emerald-300"
                  >
                    {grp}
                  </span>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-[12px] text-[#7a8a84]">
                No agent groups reported for this endpoint.
              </p>
            )}
          </section>

          {/* Endpoint Alert Counts by Severity (Wazuh Indexer) */}
          <section className="soc-card-inner p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider text-emerald-400">
                <Cpu className="h-3.5 w-3.5" />
                <span>
                  Alert Counts by Severity ({TIME_RANGE_LABELS[timeRange]})
                </span>
              </div>

              {alertSnapshot?.totalAlerts !== null &&
                alertSnapshot?.totalAlerts !== undefined && (
                  <span className="font-mono text-[11.5px] text-[#a6b4ae]">
                    Total: {alertSnapshot.totalAlerts.toLocaleString('en-US')}
                  </span>
                )}
            </div>

            {isLoadingAlerts && !alertSnapshot ? (
              <p className="mt-3 text-[12px] text-[#7a8a84]">
                {isDemoMode
                  ? 'Loading alert statistics from local demo dataset...'
                  : 'Loading alert statistics from Wazuh Indexer...'}
              </p>
            ) : indexerConnected && severitySummary ? (
              <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                {(
                  ['critical', 'high', 'medium', 'low'] as SeverityLevel[]
                ).map((sev) => {
                  const style = SEVERITY_BADGE_STYLES[sev];
                  const spec = NEXUS_SEVERITY_RANGES[sev];
                  const count = severitySummary[sev];
                  return (
                    <div
                      key={sev}
                      className={`rounded-lg border px-3 py-2.5 text-center ${style.boxClasses}`}
                    >
                      <span className="block text-[11px] font-medium text-[#c8d4cf]">
                        {style.label}
                      </span>
                      <span
                        className={`mt-1 block text-[20px] font-bold tabular-nums leading-none ${style.valueClass}`}
                      >
                        {count !== null ? count.toLocaleString('en-US') : '—'}
                      </span>
                      <span className="mt-1 block font-mono text-[10px] text-[#83918c]">
                        {spec.ruleLevelLabel}
                      </span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#24332c] bg-[#0e1512] p-3">
                <p className="text-[12px] text-[#85948f]">
                  {alertSnapshot?.indexerConnection.detail ??
                    'Wazuh Indexer alert metrics unavailable.'}
                </p>
                <button
                  type="button"
                  onClick={() => void loadEndpointAlerts()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#245940] bg-[#163a29] px-2.5 py-1 text-[11.5px] font-medium text-white hover:bg-[#1b4632] transition-colors"
                >
                  <RefreshCw className="h-3 w-3 text-emerald-300" />
                  <span>Retry</span>
                </button>
              </div>
            )}
          </section>

          {/* Recent Security Alerts for Selected Endpoint */}
          <section className="soc-card-inner p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider text-emerald-400">
                <Bell className="h-3.5 w-3.5" />
                <span>Recent Security Alerts</span>
              </div>

              <button
                type="button"
                onClick={() => onViewAllAlertsForAgent(endpoint.name)}
                className="inline-flex items-center gap-1.5 text-[12px] font-medium text-emerald-400 hover:text-emerald-300 transition-colors"
              >
                <span>View All Alerts</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {isLoadingAlerts && !alertSnapshot ? (
              <p className="mt-3 text-[12px] text-[#7a8a84]">
                Querying recent security events for {endpoint.name}...
              </p>
            ) : !indexerConnected ? (
              <p className="mt-3 text-[12px] text-[#7a8a84]">
                Recent alerts cannot be loaded while Wazuh Indexer is
                unavailable.
              </p>
            ) : recentAlerts.length === 0 ? (
              <p className="mt-3 text-[12px] text-[#7a8a84]">
                0 security alerts recorded for {endpoint.name} (#{endpoint.id})
                in {TIME_RANGE_LABELS[timeRange].toLowerCase()}.
              </p>
            ) : (
              <div className="mt-3 divide-y divide-[#18231e] rounded-lg border border-[#1d2a24] bg-[#0e1512]">
                {recentAlerts.map((alert) => {
                  const badge = SEVERITY_BADGE_STYLES[alert.severity];
                  return (
                    <div key={alert.id} className="p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10.5px] font-semibold ${badge.classes}`}
                          >
                            {badge.label}
                          </span>
                          <span className="font-mono text-[10.5px] text-[#7f8e88]">
                            L{alert.ruleLevel}
                          </span>
                          <span className="font-mono text-[11px] text-[#b4c0bb]">
                            Rule #{alert.ruleId}
                          </span>
                        </div>
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#85948f]">
                          <Clock className="h-3 w-3" />
                          {formatDisplayTimestamp(
                            alert.rawTimestamp ?? alert.timestamp,
                            preferences,
                          )}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[12.5px] font-medium text-[#e3ebe7]">
                        {alert.description}
                      </p>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
};
