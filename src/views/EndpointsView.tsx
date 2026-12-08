import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Clock,
  Eye,
  FilterX,
  LayoutGrid,
  List,
  Monitor,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  WifiOff,
  X,
} from 'lucide-react';
import { EndpointDetailsDrawer } from '../components/endpoints/EndpointDetailsDrawer';
import { useMonitoringPreferences } from '../context/PreferencesContext';
import { fetchEndpointsInventory } from '../services/socService';
import type {
  EndpointsModuleApiResponse,
  MonitoredEndpointDetail,
  TimeRangeOption,
  WazuhAgentConnectionStatus,
} from '../types/soc';
import {
  formatDisplayTimestamp,
  getTimezoneShortLabel,
} from '../utils/timestampFormatter';

interface EndpointsViewProps {
  timeRange: TimeRangeOption;
  refreshSignal: number;
  initialEndpointId?: string | null;
  onConsumeInitialEndpointId?: () => void;
  onNavigateToAlertsForAgent: (agentName: string) => void;
}

type StatusFilterOption = 'all' | WazuhAgentConnectionStatus;
type ViewModeOption = 'grid' | 'table';

const CONNECTION_BADGE_MAP: Record<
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

export const EndpointsView: React.FC<EndpointsViewProps> = ({
  timeRange,
  refreshSignal,
  initialEndpointId = null,
  onConsumeInitialEndpointId,
  onNavigateToAlertsForAgent,
}) => {
  const { preferences } = useMonitoringPreferences();
  const tzLabel = getTimezoneShortLabel(preferences.timezoneMode);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const [snapshot, setSnapshot] = useState<EndpointsModuleApiResponse | null>(
    null,
  );
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<StatusFilterOption>('all');
  const [osFilter, setOsFilter] = useState<string>('all');
  const [viewMode, setViewMode] = useState<ViewModeOption>('grid');

  const [selectedEndpoint, setSelectedEndpoint] =
    useState<MonitoredEndpointDetail | null>(null);

  const loadInventory = useCallback(async () => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const reqId = ++requestIdRef.current;

    setIsLoading(true);
    try {
      const response = await fetchEndpointsInventory(controller.signal);
      if (reqId !== requestIdRef.current || controller.signal.aborted) {
        return;
      }
      setSnapshot(response);
      setSelectedEndpoint((prev) => {
        if (!prev) return null;
        return (
          response.endpoints.find((item) => item.id === prev.id) ?? prev
        );
      });
    } catch {
      // Aborted requests are intentionally ignored so newer responses win.
    } finally {
      if (reqId === requestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadInventory();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [loadInventory, refreshSignal]);

  useEffect(() => {
    if (initialEndpointId && snapshot?.endpoints) {
      const target = snapshot.endpoints.find(
        (ep) => ep.id === initialEndpointId,
      );
      if (target) {
        setSelectedEndpoint(target);
      }
      if (onConsumeInitialEndpointId) {
        onConsumeInitialEndpointId();
      }
    }
  }, [initialEndpointId, onConsumeInitialEndpointId, snapshot?.endpoints]);

  const connection = snapshot?.connection ?? {
    connected: false,
    label: 'Wazuh: Loading',
    detail: 'Connecting to Wazuh Manager API...',
    lastChecked: null,
  };

  const summary = snapshot?.endpointSummary ?? {
    total: null,
    active: null,
    disconnected: null,
    synchronized: null,
    syncPercentage: null,
  };

  const hasSummaryData = connection.connected && summary.total !== null;
  const isDemoMode = connection.state === 'demo';
  const hasDisconnectedAgents =
    hasSummaryData && (summary.disconnected ?? 0) > 0;

  const endpoints = useMemo(
    () => snapshot?.endpoints ?? [],
    [snapshot?.endpoints],
  );

  const availableOsList = useMemo(
    () => snapshot?.availableOsList ?? [],
    [snapshot?.availableOsList],
  );

  const filteredEndpoints = useMemo(() => {
    const normalizedSearch = searchQuery.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (statusFilter !== 'all' && ep.status !== statusFilter) {
        return false;
      }
      if (osFilter !== 'all' && ep.os.name !== osFilter) {
        return false;
      }
      if (normalizedSearch) {
        const haystacks = [
          ep.name,
          ep.id,
          ep.ip ?? '',
          ep.os.displayName,
          ep.os.version ?? '',
          ep.version ?? '',
        ];
        const matches = haystacks.some((val) =>
          val.toLowerCase().includes(normalizedSearch),
        );
        if (!matches) return false;
      }
      return true;
    });
  }, [endpoints, osFilter, searchQuery, statusFilter]);

  const hasActiveFilters =
    searchQuery.trim() !== '' ||
    statusFilter !== 'all' ||
    osFilter !== 'all';

  const handleClearFilters = () => {
    setSearchQuery('');
    setStatusFilter('all');
    setOsFilter('all');
  };

  return (
    <div className="space-y-3.5">
      {/* Row 1: Endpoint Overview KPI Cards */}
      <section aria-label="Endpoint Overview Metrics">
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
          {/* Card 1: Total Monitored Agents */}
          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2a3c34]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#26352e] bg-[#161f1c]">
              <Monitor className="h-5 w-5 text-[#b4c0bb]" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Total Monitored Agents
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-white tabular-nums leading-tight">
                {hasSummaryData ? summary.total : '—'}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                {hasSummaryData
                  ? isDemoMode
                    ? 'Simulated in demo dataset'
                    : 'Registered in Wazuh Manager'
                  : 'Unavailable · Wazuh Manager offline'}
              </p>
            </div>
          </div>

          {/* Card 2: Active Agents */}
          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2a3c34]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#20543b] bg-[#11291e]">
              <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Active Agents
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-emerald-400 tabular-nums leading-tight">
                {hasSummaryData ? summary.active : '—'}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                {hasSummaryData
                  ? isDemoMode
                    ? 'Simulated active state (demo)'
                    : 'Wazuh keep-alive active'
                  : 'Unavailable · Wazuh Manager offline'}
              </p>
            </div>
          </div>

          {/* Card 3: Disconnected Agents (neutral styling when 0 disconnected) */}
          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2a3c34]">
            <div
              className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${hasDisconnectedAgents
                ? 'border-[#5c252a] bg-[#2c1518]'
                : 'border-[#26352e] bg-[#161f1c]'
                }`}
            >
              <WifiOff
                className={`h-5 w-5 ${hasDisconnectedAgents ? 'text-red-400' : 'text-[#8e9d97]'
                  }`}
              />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Disconnected Agents
              </p>
              <div
                className={`mt-0.5 text-[25px] font-bold tracking-tight tabular-nums leading-tight ${hasDisconnectedAgents ? 'text-red-400' : 'text-white'
                  }`}
              >
                {hasSummaryData ? summary.disconnected : '—'}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                {hasSummaryData
                  ? hasDisconnectedAgents
                    ? 'Keep-alive timeout exceeded'
                    : 'No disconnected agents'
                  : 'Unavailable · Wazuh Manager offline'}
              </p>
            </div>
          </div>

          {/* Card 4: Configuration Synchronization */}
          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2a3c34]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#20543b] bg-[#11291e]">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Configuration Sync
              </p>
              <div className="mt-0.5 flex items-baseline gap-2">
                <span className="text-[25px] font-bold tracking-tight text-white tabular-nums leading-tight">
                  {hasSummaryData && summary.syncPercentage !== null
                    ? `${summary.syncPercentage}%`
                    : '—'}
                </span>
                {hasSummaryData && (
                  <span className="font-mono text-[12px] text-emerald-400">
                    ({summary.synchronized ?? 0} / {summary.total ?? 0})
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                {hasSummaryData
                  ? isDemoMode
                    ? 'Policy sync (demo dataset)'
                    : 'Policy & group synchronization'
                  : 'Unavailable · Wazuh Manager offline'}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Row 2: Search, Status Filter, OS Filter & View Mode Toggle */}
      <section aria-label="Asset Inventory Controls" className="soc-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Search + Status Filter + OS Filter */}
          <div className="flex flex-1 flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
            {/* Search input */}
            <div className="relative min-w-[220px] flex-1 sm:max-w-sm">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#7f8e88]" />
              <input
                id="endpoints-search-input"
                name="endpointSearch"
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search agent name, ID, IP, or OS..."
                aria-label="Search monitored endpoints"
                className="soc-input pl-9 pr-8"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear endpoint search"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-[#7f8e88] hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {/* Status Filter */}
            <div className="flex items-center gap-2">
              <label
                htmlFor="endpoints-status-select"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                Status
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="endpoints-status-select"
                  name="endpointStatus"
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as StatusFilterOption)
                  }
                  className="soc-select min-w-[140px]"
                >
                  <option value="all">All Statuses</option>
                  <option value="active">Active</option>
                  <option value="disconnected">Disconnected</option>
                  <option value="pending">Pending</option>
                  <option value="never_connected">Never Connected</option>
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>

            {/* Dynamic Operating System Filter */}
            <div className="flex items-center gap-2">
              <label
                htmlFor="endpoints-os-select"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                OS
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="endpoints-os-select"
                  name="endpointOs"
                  value={osFilter}
                  onChange={(e) => setOsFilter(e.target.value)}
                  className="soc-select max-w-[260px] truncate"
                >
                  <option value="all">All Operating Systems</option>
                  {availableOsList.map((osName) => (
                    <option key={osName} value={osName}>
                      {osName}
                    </option>
                  ))}
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>
          </div>

          {/* Right: Clear Filters + Grid / Table Toggle */}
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

            <div
              role="group"
              aria-label="Asset view mode"
              className="inline-flex h-9 items-center rounded-lg border border-[#1f2d27] bg-[#0c1210] p-0.5"
            >
              <button
                type="button"
                onClick={() => setViewMode('grid')}
                aria-pressed={viewMode === 'grid'}
                className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[12px] font-medium transition-colors ${viewMode === 'grid'
                  ? 'bg-[#173a29] text-emerald-300 border border-[#255d42]'
                  : 'text-[#8e9d97] hover:text-white'
                  }`}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
                <span>Grid</span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('table')}
                aria-pressed={viewMode === 'table'}
                className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[12px] font-medium transition-colors ${viewMode === 'table'
                  ? 'bg-[#173a29] text-emerald-300 border border-[#255d42]'
                  : 'text-[#8e9d97] hover:text-white'
                  }`}
              >
                <List className="h-3.5 w-3.5" />
                <span>Table</span>
              </button>
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
          <span>
            Showing{' '}
            <strong className="font-mono text-[#c4d0cb]">
              {filteredEndpoints.length}
            </strong>{' '}
            of{' '}
            <strong className="font-mono text-[#c4d0cb]">
              {endpoints.length}
            </strong>{' '}
            {isDemoMode
              ? 'simulated lab endpoints (local demo dataset)'
              : 'monitored endpoints reported by Wazuh Manager'}
          </span>
          <span>
            {isDemoMode
              ? 'Reference 3-host VirtualBox lab inventory · excludes manager #000.'
              : 'Active status indicates Wazuh agent keep-alive communication (subject to manager interval; does not imply full OS/service health).'}
          </span>
        </div>
      </section>

      {/* Row 3: Monitored Assets (Grid View or Table View) */}
      {isLoading && !snapshot ? (
        <section className="soc-card px-5 py-12 text-center">
          <p className="text-[13.5px] font-semibold text-[#d4deda]">
            Loading Monitored Endpoints...
          </p>
          <p className="mt-1 text-[11.5px] text-[#7a8a84]">
            {isDemoMode
              ? 'Loading simulated lab endpoint inventory from local demonstration dataset.'
              : 'Querying Wazuh Manager REST API (/agents) for real-time asset inventory.'}
          </p>
        </section>
      ) : !connection.connected ? (
        <section className="soc-card px-5 py-12 text-center">
          <div className="mx-auto max-w-md">
            <p className="text-[13.5px] font-semibold text-[#d4deda]">
              Wazuh Manager Unavailable ({connection.label})
            </p>
            <p className="mt-1 text-[11.5px] text-[#7a8a84]">
              {connection.detail}
            </p>
            <button
              type="button"
              onClick={() => void loadInventory()}
              className="mt-3.5 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#1b4632] transition-colors"
            >
              <RefreshCw className="h-3.5 w-3.5 text-emerald-300" />
              <span>Retry Connection</span>
            </button>
          </div>
        </section>
      ) : filteredEndpoints.length === 0 ? (
        <section className="soc-card px-5 py-12 text-center">
          <div className="mx-auto max-w-md">
            <p className="text-[13.5px] font-semibold text-[#d4deda]">
              {endpoints.length === 0
                ? 'No Monitored Endpoints Registered'
                : 'No Matching Endpoints'}
            </p>
            <p className="mt-1 text-[11.5px] text-[#7a8a84]">
              {endpoints.length === 0
                ? 'Wazuh Manager API is connected, but no monitored agents were returned by GET /agents.'
                : '0 endpoints matched your current search, status, or operating system filter.'}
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
          </div>
        </section>
      ) : viewMode === 'grid' ? (
        <section
          aria-label="Monitored Assets Grid"
          className="grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-3"
        >
          {filteredEndpoints.map((ep) => {
            const statusBadge = CONNECTION_BADGE_MAP[ep.status];
            const isSynced = ep.groupConfigStatus === 'synced';
            const isServerOs = /server/i.test(ep.os.displayName);

            return (
              <article
                key={ep.id}
                tabIndex={0}
                onClick={() => setSelectedEndpoint(ep)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedEndpoint(ep);
                  }
                }}
                className="soc-card flex cursor-pointer flex-col justify-between p-4 sm:p-5 transition-colors hover:border-emerald-500/40 focus-visible:border-emerald-500/60"
              >
                <div>
                  {/* Card Top Header */}
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#22342c] bg-[#141e1a] text-emerald-400">
                        {isServerOs ? (
                          <Server className="h-5 w-5" />
                        ) : (
                          <Monitor className="h-5 w-5" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-baseline gap-2">
                          <h3 className="text-[15px] font-bold text-white truncate">
                            {ep.name}
                          </h3>
                          <span className="font-mono text-[11.5px] text-emerald-400/90">
                            #{ep.id}
                          </span>
                        </div>
                        <p className="font-mono text-[12px] text-[#98a6a0]">
                          {ep.ip ?? 'IP not reported'}
                        </p>
                      </div>
                    </div>

                    <span
                      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusBadge.classes}`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${statusBadge.dotClass}`}
                      />
                      <span>
                        {isDemoMode && ep.status === 'active'
                          ? 'Active (Demo)'
                          : statusBadge.label}
                      </span>
                    </span>
                  </div>

                  {/* Metadata Rows */}
                  <div className="mt-4 space-y-2 rounded-lg border border-[#1d2a24] bg-[#0e1512] p-3 text-[12px]">
                    <div className="flex items-start justify-between gap-3">
                      <span className="text-[#7f8e88] shrink-0">OS</span>
                      <span
                        title={ep.os.displayName}
                        className="text-right font-medium text-[#e3ebe7] leading-snug"
                      >
                        {ep.os.displayName}
                      </span>
                    </div>

                    {ep.os.version && (
                      <div className="flex items-baseline justify-between gap-3">
                        <span className="text-[#7f8e88] shrink-0">
                          OS Version / Arch
                        </span>
                        <span className="text-right font-mono text-[11.5px] text-[#b4c0bb] tabular-nums">
                          {ep.os.version}
                          {ep.os.arch ? ` (${ep.os.arch})` : ''}
                        </span>
                      </div>
                    )}

                    <div className="flex items-baseline justify-between gap-3">
                      <span className="text-[#7f8e88] shrink-0">
                        Agent Version
                      </span>
                      <span className="text-right font-mono text-[11.5px] text-[#b4c0bb] whitespace-nowrap">
                        {ep.version ?? '—'}
                      </span>
                    </div>

                    <div className="flex items-baseline justify-between gap-3">
                      <span className="text-[#7f8e88] shrink-0">
                        Config Sync
                      </span>
                      <span
                        className={`font-mono text-[11.5px] font-medium ${isSynced ? 'text-emerald-400' : 'text-[#a3b0ab]'
                          }`}
                      >
                        {ep.groupConfigStatus}
                      </span>
                    </div>

                    <div className="flex items-baseline justify-between gap-3">
                      <span className="text-[#7f8e88] shrink-0">
                        Last Keep-Alive
                      </span>
                      <span className="text-right font-mono text-[11px] text-[#98a6a0] whitespace-nowrap tabular-nums">
                        {ep.rawLastKeepAlive || ep.lastKeepAlive
                          ? formatDisplayTimestamp(
                            ep.rawLastKeepAlive ?? ep.lastKeepAlive,
                            preferences,
                          )
                          : '—'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Card Footer */}
                <div className="mt-3.5 flex items-center justify-between border-t border-[#18231e] pt-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {ep.groups.map((grp) => (
                      <span
                        key={grp}
                        className="rounded border border-[#24342d] bg-[#121a17] px-2 py-0.5 font-mono text-[10.5px] text-[#9eb0a9]"
                      >
                        group: {grp}
                      </span>
                    ))}
                  </div>

                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedEndpoint(ep);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[11.5px] font-medium text-emerald-400 hover:border-emerald-500/45 hover:bg-[#15221c] hover:text-emerald-300 transition-colors"
                  >
                    <Eye className="h-3.5 w-3.5" />
                    <span>Inspect Endpoint</span>
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      ) : (
        <section aria-label="Monitored Assets Table" className="soc-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[920px] border-collapse text-left">
              <thead>
                <tr className="border-y border-[#1b2722] bg-[#0c1210] text-[11.5px] font-medium uppercase tracking-wider text-[#85948f]">
                  <th className="py-2.5 pl-5 pr-4 w-[165px] whitespace-nowrap">
                    Agent Name &amp; ID
                  </th>
                  <th className="py-2.5 px-4 min-w-[230px]">Operating System</th>
                  <th className="py-2.5 px-4 w-[140px] whitespace-nowrap">
                    Reported IP
                  </th>
                  <th className="py-2.5 px-4 w-[135px] whitespace-nowrap">
                    Agent Version
                  </th>
                  <th className="py-2.5 px-4 w-[150px] whitespace-nowrap">
                    Status
                  </th>
                  <th className="py-2.5 px-4 w-[110px] whitespace-nowrap">
                    Config Sync
                  </th>
                  <th className="py-2.5 px-4 w-[205px] whitespace-nowrap">
                    Last Keep-Alive ({tzLabel})
                  </th>
                  <th className="py-2.5 pl-2 pr-5 w-[105px] text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#17201c] text-[13px]">
                {filteredEndpoints.map((ep) => {
                  const statusBadge = CONNECTION_BADGE_MAP[ep.status];
                  const isSynced = ep.groupConfigStatus === 'synced';
                  return (
                    <tr
                      key={ep.id}
                      tabIndex={0}
                      onClick={() => setSelectedEndpoint(ep)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedEndpoint(ep);
                        }
                      }}
                      className="cursor-pointer transition-colors hover:bg-[#141c19]/80 focus-visible:bg-[#141c19]"
                    >
                      <td className="py-3 pl-5 pr-4 whitespace-nowrap">
                        <div className="font-semibold text-white">
                          {ep.name}
                        </div>
                        <div className="font-mono text-[11px] text-emerald-400/85">
                          ID #{ep.id}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-[#e3ebe7] leading-snug">
                          {ep.os.displayName}
                        </div>
                        {ep.os.version && (
                          <div className="mt-0.5 font-mono text-[11px] text-[#7f8e88] tabular-nums">
                            {ep.os.version}
                            {ep.os.arch ? ` · ${ep.os.arch}` : ''}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[12.5px] text-[#b4c0bb] whitespace-nowrap tabular-nums">
                        {ep.ip ?? '—'}
                      </td>
                      <td className="py-3 px-4 font-mono text-[12px] text-[#b4c0bb] whitespace-nowrap">
                        {ep.version ?? '—'}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusBadge.classes}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${statusBadge.dotClass}`}
                          />
                          <span>
                        {isDemoMode && ep.status === 'active'
                          ? 'Active (Demo)'
                          : statusBadge.label}
                      </span>
                        </span>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`font-mono text-[12px] font-medium ${isSynced ? 'text-emerald-400' : 'text-[#a3b0ab]'
                            }`}
                        >
                          {ep.groupConfigStatus}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[12px] text-[#98a6a0] whitespace-nowrap tabular-nums">
                        <span className="inline-flex items-center gap-1.5">
                          <Clock className="h-3 w-3 shrink-0 text-[#75857f]" />
                          {ep.rawLastKeepAlive || ep.lastKeepAlive
                            ? formatDisplayTimestamp(
                              ep.rawLastKeepAlive ?? ep.lastKeepAlive,
                              preferences,
                            )
                            : '—'}
                        </span>
                      </td>
                      <td className="py-3 pl-2 pr-5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEndpoint(ep);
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
            </table>
          </div>
        </section>
      )}

      {/* Detailed Endpoint Inspection Drawer */}
      <EndpointDetailsDrawer
        endpoint={selectedEndpoint}
        timeRange={timeRange}
        isDemoMode={isDemoMode}
        onClose={() => setSelectedEndpoint(null)}
        onViewAllAlertsForAgent={(agentName) => {
          setSelectedEndpoint(null);
          onNavigateToAlertsForAgent(agentName);
        }}
      />
    </div>
  );
};
