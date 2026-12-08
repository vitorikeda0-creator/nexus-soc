import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FilterX,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { AlertInspectionDrawer } from '../components/alerts/AlertInspectionDrawer';
import { SeverityCards } from '../components/overview/SeverityCards';
import { NEXUS_SEVERITY_RANGES } from '../config/severityClassification';
import { useMonitoringPreferences } from '../context/PreferencesContext';
import {
  exportAlertsCsv,
  fetchPaginatedAlerts,
} from '../services/socService';
import type {
  AlertSeverityFilter,
  AlertsModuleApiResponse,
  ConnectionStatus,
  SecurityAlertRecord,
  SeverityLevel,
  TimeRangeOption,
} from '../types/soc';
import {
  formatDisplayTimestamp,
  getTimezoneShortLabel,
} from '../utils/timestampFormatter';

interface AlertsViewProps {
  timeRange: TimeRangeOption;
  refreshSignal: number;
  initialAgentFilter?: string | null;
  onConsumeInitialAgentFilter?: () => void;
  onIndexerStatusUpdate?: (status: ConnectionStatus) => void;
  onOpenInvestigation?: (investigationId: string) => void;
}

const DEFAULT_PAGE_SIZE = 25;

const SEVERITY_BADGE_CLASSES: Record<
  SeverityLevel,
  { label: string; classes: string }
> = {
  critical: {
    label: 'Critical',
    classes: 'bg-[#31171a] border-[#5b2429] text-red-300',
  },
  high: {
    label: 'High',
    classes: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  },
  medium: {
    label: 'Medium',
    classes: 'bg-[#13293a] border-[#214866] text-sky-300',
  },
  low: {
    label: 'Low',
    classes: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
  },
};

const TIME_RANGE_LABELS: Record<TimeRangeOption, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

export const AlertsView: React.FC<AlertsViewProps> = ({
  timeRange,
  refreshSignal,
  initialAgentFilter = null,
  onConsumeInitialAgentFilter,
  onIndexerStatusUpdate,
  onOpenInvestigation,
}) => {
  const [severityFilter, setSeverityFilter] =
    useState<AlertSeverityFilter>('all');
  const [agentFilter, setAgentFilter] = useState<string>(
    initialAgentFilter || 'all',
  );
  const [searchInput, setSearchInput] = useState<string>('');
  const [appliedSearch, setAppliedSearch] = useState<string>('');
  const [page, setPage] = useState<number>(1);

  const { preferences } = useMonitoringPreferences();
  const tzLabel = getTimezoneShortLabel(preferences.timezoneMode);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const prevTimeRangeRef = useRef<TimeRangeOption>(timeRange);

  const [snapshot, setSnapshot] = useState<AlertsModuleApiResponse | null>(
    null,
  );
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [selectedAlert, setSelectedAlert] =
    useState<SecurityAlertRecord | null>(null);

  const [isExporting, setIsExporting] = useState<boolean>(false);
  const [exportFeedback, setExportFeedback] = useState<{
    type: 'info' | 'error';
    message: string;
  } | null>(null);

  // Debounce search input by 250ms and reset to page 1
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const trimmed = searchInput.trim();
      setAppliedSearch((prev) => {
        if (prev !== trimmed) {
          setPage(1);
        }
        return trimmed;
      });
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  // Apply external agent filter preset when navigating from Endpoints module
  useEffect(() => {
    if (initialAgentFilter) {
      setAgentFilter(initialAgentFilter);
      setSeverityFilter('all');
      setSearchInput('');
      setAppliedSearch('');
      setPage(1);
      if (onConsumeInitialAgentFilter) {
        onConsumeInitialAgentFilter();
      }
    }
  }, [initialAgentFilter, onConsumeInitialAgentFilter]);

  const effectivePage =
    prevTimeRangeRef.current !== timeRange ? 1 : page;

  useEffect(() => {
    if (prevTimeRangeRef.current !== timeRange) {
      prevTimeRangeRef.current = timeRange;
      if (page !== 1) {
        setPage(1);
      }
    }
  }, [page, timeRange]);

  const loadAlerts = useCallback(async () => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const reqId = ++requestIdRef.current;

    setIsLoading(true);
    try {
      const response = await fetchPaginatedAlerts(
        {
          range: timeRange,
          severity: severityFilter,
          agent: agentFilter,
          search: appliedSearch,
          page: effectivePage,
          pageSize: DEFAULT_PAGE_SIZE,
        },
        controller.signal,
      );
      if (reqId !== requestIdRef.current || controller.signal.aborted) {
        return;
      }
      setSnapshot(response);
      if (response.pagination.page !== page) {
        setPage(response.pagination.page);
      }
      if (onIndexerStatusUpdate) {
        onIndexerStatusUpdate(response.indexerConnection);
      }
    } catch {
      // Aborted requests are intentionally ignored so newer responses win.
    } finally {
      if (reqId === requestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, [
    agentFilter,
    appliedSearch,
    effectivePage,
    onIndexerStatusUpdate,
    page,
    severityFilter,
    timeRange,
  ]);

  useEffect(() => {
    void loadAlerts();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [loadAlerts, refreshSignal]);

  const hasActiveFilters =
    severityFilter !== 'all' ||
    agentFilter !== 'all' ||
    searchInput.trim() !== '' ||
    appliedSearch !== '';

  const handleClearFilters = () => {
    setSeverityFilter('all');
    setAgentFilter('all');
    setSearchInput('');
    setAppliedSearch('');
    setPage(1);
    setExportFeedback(null);
  };

  const handleExportCsv = async () => {
    setIsExporting(true);
    setExportFeedback(null);
    try {
      const result = await exportAlertsCsv({
        range: timeRange,
        severity: severityFilter,
        agent: agentFilter,
        search: appliedSearch,
      });

      const isDemoExport = snapshot?.indexerConnection.state === 'demo';
      const blob = new Blob([result.csv], {
        type: 'text/csv;charset=utf-8;',
      });
      const downloadUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = downloadUrl;
      anchor.download = isDemoExport
        ? `nexus-soc-demo-alerts-${timeRange}.csv`
        : `nexus-soc-alerts-${timeRange}.csv`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(downloadUrl);

      const capNote =
        result.totalMatching > result.exportLimit
          ? ` (capped at ${result.exportLimit.toLocaleString('en-US')} of ${result.totalMatching.toLocaleString('en-US')} matching alerts)`
          : '';
      setExportFeedback({
        type: 'info',
        message: isDemoExport
          ? `Exported ${result.exportedCount.toLocaleString('en-US')} demo records to CSV from local demonstration dataset${capNote}.`
          : `Exported ${result.exportedCount.toLocaleString('en-US')} records to CSV${capNote}.`,
      });
    } catch (error) {
      setExportFeedback({
        type: 'error',
        message:
          error instanceof Error
            ? error.message
            : 'Failed to export filtered alerts to CSV.',
      });
    } finally {
      setIsExporting(false);
    }
  };

  const indexerConnection: ConnectionStatus = snapshot?.indexerConnection ?? {
    connected: false,
    label: 'Indexer: Loading',
    detail: 'Connecting to Wazuh Indexer...',
    lastChecked: null,
  };

  const severitySummary = snapshot?.severitySummary ?? {
    critical: null,
    high: null,
    medium: null,
    low: null,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  };

  const availableAgents = useMemo(() => {
    const list = snapshot?.availableAgents ?? [];
    if (agentFilter !== 'all' && !list.includes(agentFilter)) {
      return [...list, agentFilter];
    }
    return list;
  }, [agentFilter, snapshot?.availableAgents]);

  const alerts = snapshot?.alerts ?? [];
  const pagination = snapshot?.pagination ?? {
    page: 1,
    pageSize: DEFAULT_PAGE_SIZE,
    totalItems: 0,
    totalPages: 1,
    maxResultWindow: 10000,
    windowCapped: false,
  };

  const rangeStartItem =
    pagination.totalItems > 0
      ? (pagination.page - 1) * pagination.pageSize + 1
      : 0;
  const rangeEndItem = Math.min(
    pagination.totalItems,
    pagination.page * pagination.pageSize,
  );

  return (
    <div className="space-y-3.5">
      {/* Row 1: Four Centralized Severity Summary Cards */}
      <SeverityCards
        summary={severitySummary}
        indexerConnection={indexerConnection}
        isLoading={isLoading && !snapshot}
        activeSeverity={severityFilter}
        onSelectSeverity={(level) => {
          setSeverityFilter((prev) => (prev === level ? 'all' : level));
          setPage(1);
        }}
      />

      {/* Row 2: Triage Controls — Search, Filters, Clear & Bounded CSV Export */}
      <section aria-label="Alert Triage Filters" className="soc-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Search + Severity Filter + Agent Filter */}
          <div className="flex flex-1 flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
            {/* Search by description or rule ID */}
            <div className="relative min-w-[220px] flex-1 sm:max-w-sm">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#7f8e88]" />
              <input
                id="alerts-search-input"
                name="alertSearch"
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search description or rule ID (e.g. 60204)..."
                aria-label="Search by alert description or rule ID"
                className="soc-input pl-9 pr-8"
              />
              {searchInput && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchInput('');
                    setAppliedSearch('');
                    setPage(1);
                  }}
                  aria-label="Clear search query"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-[#7f8e88] hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {/* Severity Select */}
            <div className="flex items-center gap-2">
              <label
                htmlFor="alerts-severity-select"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                Severity
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="alerts-severity-select"
                  name="alertSeverity"
                  value={severityFilter}
                  onChange={(e) => {
                    setSeverityFilter(e.target.value as AlertSeverityFilter);
                    setPage(1);
                  }}
                  className="soc-select min-w-[175px]"
                >
                  <option value="all">All Severities</option>
                  <option value="critical">
                    Critical ({NEXUS_SEVERITY_RANGES.critical.ruleLevelLabel})
                  </option>
                  <option value="high">
                    High ({NEXUS_SEVERITY_RANGES.high.ruleLevelLabel})
                  </option>
                  <option value="medium">
                    Medium ({NEXUS_SEVERITY_RANGES.medium.ruleLevelLabel})
                  </option>
                  <option value="low">
                    Low ({NEXUS_SEVERITY_RANGES.low.ruleLevelLabel})
                  </option>
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>

            {/* Agent Select */}
            <div className="flex items-center gap-2">
              <label
                htmlFor="alerts-agent-select"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                Agent
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="alerts-agent-select"
                  name="alertAgent"
                  value={agentFilter}
                  onChange={(e) => {
                    setAgentFilter(e.target.value);
                    setPage(1);
                  }}
                  className="soc-select min-w-[145px] font-mono text-[12px]"
                >
                  <option value="all">All Agents</option>
                  {availableAgents.map((agentName) => (
                    <option key={agentName} value={agentName}>
                      {agentName}
                    </option>
                  ))}
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>
          </div>

          {/* Right: Clear Filters + CSV Export (max 1,000) */}
          <div className="flex flex-wrap items-center gap-2.5">
            {hasActiveFilters && (
              <button
                type="button"
                onClick={handleClearFilters}
                className="soc-btn-secondary h-9"
              >
                <FilterX className="h-3.5 w-3.5 text-emerald-400" />
                <span>Clear Filters</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={
                isExporting ||
                !indexerConnection.connected ||
                pagination.totalItems === 0
              }
              title="Export up to 1,000 matching alerts (visible table columns only, protected against CSV formula injection)"
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#214e38] bg-[#122b20] px-3.5 text-[12px] font-medium text-emerald-300 hover:bg-[#173628] hover:text-emerald-200 disabled:opacity-50 disabled:pointer-events-none transition-colors"
            >
              <Download className="h-3.5 w-3.5" />
              <span>
                {isExporting ? 'Exporting...' : 'Export CSV (Max 1,000)'}
              </span>
            </button>
          </div>
        </div>

        {/* Active filter pills + window sync */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
          <div className="flex flex-wrap items-center gap-2">
            <span>
              Window:{' '}
              <strong className="font-medium text-[#b8c5c0]">
                {TIME_RANGE_LABELS[timeRange]}
              </strong>{' '}
              · excludes manager #000
            </span>
            {severityFilter !== 'all' && (
              <button
                type="button"
                onClick={() => {
                  setSeverityFilter('all');
                  setPage(1);
                }}
                className="inline-flex items-center gap-1 rounded border border-[#243d32] bg-[#102018] px-2 py-0.5 text-[10.5px] font-medium text-emerald-300 hover:border-emerald-500/50"
              >
                <span>Severity: {severityFilter}</span>
                <X className="h-3 w-3" />
              </button>
            )}
            {agentFilter !== 'all' && (
              <button
                type="button"
                onClick={() => {
                  setAgentFilter('all');
                  setPage(1);
                }}
                className="inline-flex items-center gap-1 rounded border border-[#243d32] bg-[#102018] px-2 py-0.5 font-mono text-[10.5px] font-medium text-emerald-300 hover:border-emerald-500/50"
              >
                <span>Agent: {agentFilter}</span>
                <X className="h-3 w-3" />
              </button>
            )}
            {appliedSearch && (
              <button
                type="button"
                onClick={() => {
                  setSearchInput('');
                  setAppliedSearch('');
                  setPage(1);
                }}
                className="inline-flex items-center gap-1 rounded border border-[#243d32] bg-[#102018] px-2 py-0.5 text-[10.5px] font-medium text-emerald-300 hover:border-emerald-500/50"
              >
                <span>Query: &ldquo;{appliedSearch}&rdquo;</span>
                <X className="h-3 w-3" />
              </button>
            )}
            {snapshot?.partialFailure && (
              <span className="inline-flex items-center gap-1 text-amber-300">
                <AlertCircle className="h-3 w-3" />
                Partial shard response reported by OpenSearch
              </span>
            )}
          </div>
          <span>
            CSV exports visible columns (up to 1,000 newest matching records).
          </span>
        </div>

        {exportFeedback && (
          <div
            className={`mt-2.5 flex items-center justify-between rounded-lg border px-3 py-2 text-[12px] ${exportFeedback.type === 'error'
              ? 'border-[#5b2429] bg-[#261215] text-red-300'
              : 'border-[#1f4f38] bg-[#10241b] text-emerald-300'
              }`}
          >
            <span>{exportFeedback.message}</span>
            <button
              type="button"
              onClick={() => setExportFeedback(null)}
              aria-label="Dismiss export notice"
              className="ml-3 text-current opacity-75 hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </section>

      {/* Row 3: Paginated Security Events Table */}
      <section aria-label="Security Events Table" className="soc-card overflow-hidden">
        {/* Table Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 pt-4 pb-3 sm:px-5">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
            <div>
              <h2 className="text-[15px] font-semibold text-white leading-snug">
                Security Event Stream
              </h2>
              <p className="text-[11.5px] text-[#7f8e88]">
                {indexerConnection.connected
                  ? indexerConnection.state === 'demo'
                    ? `Sorted by timestamp (newest first) · ${pagination.totalItems.toLocaleString('en-US')} matching demo events (local dataset)`
                    : `Sorted by timestamp (newest first) · ${pagination.totalItems.toLocaleString('en-US')} matching events`
                  : indexerConnection.detail}
              </p>
            </div>
          </div>

          {!indexerConnection.connected && !isLoading && (
            <button
              type="button"
              onClick={() => void loadAlerts()}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 text-[12px] font-medium text-white hover:bg-[#1b4632] transition-colors"
            >
              <RefreshCw className="h-3.5 w-3.5 text-emerald-300" />
              <span>Retry Connection</span>
            </button>
          )}
        </div>

        {/* Mobile Event Cards (clean readable triage on < md) */}
        {alerts.length > 0 && (
          <div className="divide-y divide-[#17201c] border-t border-[#1b2722] md:hidden">
            {alerts.map((alert) => {
              const badge = SEVERITY_BADGE_CLASSES[alert.severity];
              const isSelected = selectedAlert?.id === alert.id;
              return (
                <div
                  key={`mobile-${alert.id}`}
                  onClick={() => setSelectedAlert(alert)}
                  className={`cursor-pointer p-3.5 transition-colors ${isSelected ? 'bg-emerald-500/10' : 'hover:bg-[#141c19]/80'
                    }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`inline-flex items-center justify-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${badge.classes}`}
                      >
                        {badge.label}
                      </span>
                      <span className="font-mono text-[10.5px] tabular-nums text-[#7f8e88]">
                        L{alert.ruleLevel} · #{alert.ruleId}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedAlert(alert);
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[11px] font-medium text-emerald-400 hover:border-emerald-500/40"
                    >
                      <Eye className="h-3 w-3" />
                      <span>Inspect</span>
                    </button>
                  </div>

                  <p className="mt-2 text-[13px] font-medium leading-snug text-[#e3ebe7]">
                    {alert.description}
                  </p>

                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[#8fa39b]">
                    <span>
                      {alert.agentName}
                      {alert.agentId ? ` #${alert.agentId}` : ''}
                    </span>
                    <span className="tabular-nums text-[#7f8e88]">
                      {formatDisplayTimestamp(
                        alert.rawTimestamp ?? alert.timestamp,
                        preferences,
                      )}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Desktop / Tablet Table Content */}
        <div className="hidden overflow-x-auto md:block">
          <table className="w-full min-w-[780px] border-collapse text-left">
            <thead>
              <tr className="border-y border-[#1b2722] bg-[#0c1210] text-[11.5px] font-medium uppercase tracking-wider text-[#85948f]">
                <th
                  aria-sort="descending"
                  className="py-2.5 pl-5 pr-4 w-[210px] whitespace-nowrap"
                >
                  <span className="inline-flex items-center gap-1">
                    <span>Timestamp ({tzLabel})</span>
                    <span className="text-emerald-400" aria-hidden="true">
                      ↓
                    </span>
                  </span>
                </th>
                <th className="py-2.5 px-4 w-[140px] whitespace-nowrap">
                  Severity
                </th>
                <th className="py-2.5 px-4 min-w-[230px]">
                  Event Description
                </th>
                <th className="py-2.5 px-4 w-[95px] whitespace-nowrap">
                  Rule ID
                </th>
                <th className="py-2.5 px-4 w-[165px] whitespace-nowrap">
                  Source Agent
                </th>
                <th className="py-2.5 pl-2 pr-5 w-[105px] text-right">
                  Actions
                </th>
              </tr>
            </thead>

            {alerts.length > 0 && (
              <tbody className="divide-y divide-[#17201c] text-[13px]">
                {alerts.map((alert) => {
                  const badge = SEVERITY_BADGE_CLASSES[alert.severity];
                  const isSelected = selectedAlert?.id === alert.id;
                  return (
                    <tr
                      key={alert.id}
                      tabIndex={0}
                      onClick={() => setSelectedAlert(alert)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedAlert(alert);
                        }
                      }}
                      className={`cursor-pointer transition-colors ${isSelected
                        ? 'bg-emerald-500/10'
                        : 'hover:bg-[#141c19]/80 focus-visible:bg-[#141c19]'
                        }`}
                    >
                      <td className="py-2.5 pl-5 pr-4 font-mono text-[12px] text-[#98a6a0] whitespace-nowrap tabular-nums">
                        {formatDisplayTimestamp(
                          alert.rawTimestamp ?? alert.timestamp,
                          preferences,
                        )}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <span
                            className={`inline-flex min-w-[72px] items-center justify-center rounded-md border px-2.5 py-0.5 text-[11.5px] font-medium ${badge.classes}`}
                          >
                            {badge.label}
                          </span>
                          <span
                            title={`Wazuh rule.level ${alert.ruleLevel}`}
                            className="font-mono text-[10.5px] tabular-nums text-[#7f8e88]"
                          >
                            L{alert.ruleLevel}
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-[#e3ebe7] font-medium">
                        {alert.description}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[12.5px] text-[#b4c0bb] whitespace-nowrap tabular-nums">
                        {alert.ruleId}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[12.5px] text-[#b4c0bb] whitespace-nowrap">
                        <span>{alert.agentName}</span>
                        {alert.agentId && (
                          <span className="ml-1.5 text-[10.5px] text-[#75857f]">
                            #{alert.agentId}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pl-2 pr-5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedAlert(alert);
                          }}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[11.5px] font-medium text-emerald-400 hover:border-emerald-500/40 hover:bg-[#15221c] hover:text-emerald-300 transition-colors"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          <span>Inspect</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            )}
          </table>
        </div>

        {/* Empty / Loading / Error State */}
        {alerts.length === 0 && (
          <div className="border-t border-[#17201c] px-5 py-10 text-center">
            <div className="mx-auto max-w-md">
              {isLoading ? (
                <>
                  <p className="text-[13.5px] font-semibold text-[#d4deda]">
                    Loading Security Events...
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#7a8a84]">
                    {indexerConnection.state === 'demo'
                      ? 'Evaluating active triage filters against the local demonstration dataset.'
                      : 'Querying Wazuh Indexer (wazuh-alerts-*) with active triage filters.'}
                  </p>
                </>
              ) : indexerConnection.connected ? (
                <>
                  <p className="text-[13.5px] font-semibold text-[#d4deda]">
                    No Matching Security Alerts
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#7a8a84]">
                    {hasActiveFilters
                      ? '0 events matched your current search, severity, or agent filters within the selected time window.'
                      : indexerConnection.state === 'demo'
                        ? '0 demonstration alerts occurred in the selected time range.'
                        : 'Wazuh Indexer is connected (wazuh-alerts-*), and 0 alerts occurred in the selected time range.'}
                  </p>
                  {hasActiveFilters && (
                    <button
                      type="button"
                      onClick={handleClearFilters}
                      className="mt-3.5 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#1b4632] transition-colors"
                    >
                      <FilterX className="h-3.5 w-3.5 text-emerald-300" />
                      <span>Clear Active Filters</span>
                    </button>
                  )}
                </>
              ) : (
                <>
                  <p className="text-[13.5px] font-semibold text-[#d4deda]">
                    Wazuh Indexer Unavailable ({indexerConnection.label})
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#7a8a84]">
                    {indexerConnection.detail}
                  </p>
                  <button
                    type="button"
                    onClick={() => void loadAlerts()}
                    className="mt-3.5 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#1b4632] transition-colors"
                  >
                    <RefreshCw className="h-3.5 w-3.5 text-emerald-300" />
                    <span>Retry Query</span>
                  </button>
                </>
              )}
            </div>
          </div>
        )}

        {/* Server-Side Pagination Footer */}
        <div className="flex flex-col gap-3 border-t border-[#1b2722] bg-[#0c1210] px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-5">
          <div className="text-[12px] text-[#85948f]">
            {pagination.totalItems > 0 ? (
              <span>
                Showing{' '}
                <strong className="font-mono text-[#d8e1dd]">
                  {rangeStartItem.toLocaleString('en-US')}–
                  {rangeEndItem.toLocaleString('en-US')}
                </strong>{' '}
                of{' '}
                <strong className="font-mono text-[#d8e1dd]">
                  {pagination.totalItems.toLocaleString('en-US')}
                </strong>{' '}
                alerts ({pagination.pageSize} per page)
                {pagination.windowCapped && (
                  <span className="ml-1.5 text-[#7f8e88]">
                    · Paging bounded to first{' '}
                    {pagination.maxResultWindow.toLocaleString('en-US')} results
                  </span>
                )}
              </span>
            ) : (
              <span>0 results</span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPage((prev) => Math.max(1, prev - 1))}
              disabled={isLoading || pagination.page <= 1}
              aria-label="Previous page"
              className="inline-flex h-8 items-center gap-1 rounded-lg border border-[#1f2d27] bg-[#111815] px-2.5 text-[12px] font-medium text-[#c4d0cb] hover:border-[#2e4239] hover:text-white disabled:opacity-45 disabled:pointer-events-none transition-colors"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              <span>Previous</span>
            </button>

            <span className="px-2 font-mono text-[12px] text-[#b4c0bb]">
              Page {pagination.page} of {pagination.totalPages}
            </span>

            <button
              type="button"
              onClick={() =>
                setPage((prev) => Math.min(pagination.totalPages, prev + 1))
              }
              disabled={isLoading || pagination.page >= pagination.totalPages}
              aria-label="Next page"
              className="inline-flex h-8 items-center gap-1 rounded-lg border border-[#1f2d27] bg-[#111815] px-2.5 text-[12px] font-medium text-[#c4d0cb] hover:border-[#2e4239] hover:text-white disabled:opacity-45 disabled:pointer-events-none transition-colors"
            >
              <span>Next</span>
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* Right-Side Alert Inspection Drawer */}
      <AlertInspectionDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onOpenInvestigation={onOpenInvestigation}
      />
    </div>
  );
};
