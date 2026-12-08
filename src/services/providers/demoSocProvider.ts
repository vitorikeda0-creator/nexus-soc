import { getSessionDemoDataset } from '../../demo/seedDataset.ts';
import {
  MAX_CSV_EXPORT_RECORDS,
  MAX_OPENSEARCH_RESULT_WINDOW,
  aggregatePerAgentAlertsFromHits,
  buildAlertTrendFromHits,
  buildEmptyAlertTrend,
  buildRecentAlertsFromHits,
  buildSafeAlertsCsv,
  filterAlertHitsByTimeRange,
  filterMonitoredAlertHits,
  lookupEvidenceFromHits,
  queryEndpointAlertsFromHits,
  queryPaginatedAlertsFromHits,
  sortAlertHitsByTimestamp,
  validateAlertsFilterParams,
  validateEvidenceRefs,
} from '../../domain/alertsDomain.ts';
import {
  PLANNED_PACKET_TRACER_VLANS,
  buildEndpointSummaryFromAgents,
  buildEndpointsListFromRaw,
  buildInfrastructureNodesFromAgents,
  createUnavailableEndpointSummary,
  createUnverifiedInfrastructureNodes,
  isValidEndpointAgentId,
} from '../../domain/endpointsDomain.ts';
import {
  aggregateAlertsBySeverity,
  createUnavailableSeveritySummary,
} from '../../domain/severityAggregation.ts';
import { parseTimeRangeOption } from '../../domain/timeRange.ts';
import type {
  WazuhDemoDataset,
  WazuhIndexerHit,
} from '../../domain/wazuhTypes.ts';
import { validateWazuhDemoDataset } from '../../domain/wazuhValidation.ts';
import type {
  AlertsFilterParams,
  AlertsModuleApiResponse,
  ConnectionStatus,
  EndpointAlertsApiResponse,
  EndpointSummary,
  EndpointsModuleApiResponse,
  InvestigationEvidenceApiResponse,
  MonitoredEndpoint,
  NetworkLiveApiResponse,
  SocOverviewSnapshot,
  SystemDiagnosticsApiResponse,
  TimeRangeOption,
} from '../../types/soc.ts';
import {
  DemoProviderNotReadyError,
  type AlertsCsvExportResult,
  type DemoSocProviderOptions,
  type SocDataProvider,
} from './types.ts';

const UNCONFIGURED_DETAIL =
  'Demo dataset is not loaded. No telemetry or metrics are fabricated.';

function resolveAppVersion(): string | null {
  try {
    return typeof __APP_VERSION__ === 'string' && __APP_VERSION__.trim()
      ? __APP_VERSION__.trim()
      : null;
  } catch {
    return null;
  }
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new DOMException('The operation was aborted.', 'AbortError');
  }
}

function buildUnconfiguredConnection(
  source: 'manager' | 'indexer',
  checkedAt: string,
): ConnectionStatus {
  return {
    connected: false,
    state: 'unconfigured',
    label:
      source === 'manager'
        ? 'Wazuh: Demo Unconfigured'
        : 'Indexer: Demo Unconfigured',
    detail: UNCONFIGURED_DETAIL,
    lastChecked: checkedAt,
  };
}

/**
 * Standalone in-browser demonstration provider.
 *
 * Guarantees:
 * - Zero network requests to the BFF, Wazuh Manager, Wazuh Indexer, or private lab IPs.
 * - Reuses 100% of the isomorphic domain rules in `src/domain/`.
 * - Uses explicit `state: 'demo'` statuses so demo data is never presented as
 *   a live Wazuh connection, and never fabricates latency or TLS verification checks.
 */
export class DemoSocProvider implements SocDataProvider {
  readonly mode = 'demo' as const;
  readonly label = 'Standalone In-Browser Demo Provider';

  private dataset: WazuhDemoDataset | null = null;
  private cachedMonitoredAlerts: WazuhIndexerHit[] = [];
  private cachedEndpointsResult: ReturnType<
    typeof buildEndpointsListFromRaw
  > | null = null;
  private cachedEndpointSummary: EndpointSummary | null = null;
  private readonly now: () => Date;

  constructor(options: DemoSocProviderOptions = {}) {
    if (options.dataset === null) {
      this.now = options.now ?? (() => new Date());
      this.dataset = null;
      return;
    }

    if (options.dataset !== undefined) {
      this.now = options.now ?? (() => new Date());
      this.setDataset(options.dataset);
      return;
    }

    const session = getSessionDemoDataset(
      options.now ? options.now() : undefined,
      options.storage,
    );
    this.now =
      options.storage !== undefined
        ? () => new Date(session.referenceTime.getTime())
        : (options.now ?? (() => new Date(session.referenceTime.getTime())));
    this.setDataset(session.dataset);
  }

  hasDataset(): boolean {
    return this.dataset !== null;
  }

  getDataset(): WazuhDemoDataset | null {
    return this.dataset;
  }

  getDatasetMetadata(): WazuhDemoDataset['metadata'] | null {
    return this.dataset ? { ...this.dataset.metadata } : null;
  }

  setDataset(dataset: WazuhDemoDataset | null): void {
    if (dataset === null) {
      this.dataset = null;
      this.cachedMonitoredAlerts = [];
      this.cachedEndpointsResult = null;
      this.cachedEndpointSummary = null;
      return;
    }
    const validation = validateWazuhDemoDataset(dataset);
    if (!validation.valid) {
      throw new Error(
        `Invalid WazuhDemoDataset: ${validation.errors.join('; ')}`,
      );
    }
    this.dataset = dataset;
    this.cachedMonitoredAlerts = sortAlertHitsByTimestamp(
      filterMonitoredAlertHits(dataset.alerts),
      'desc',
    );
    this.cachedEndpointsResult = buildEndpointsListFromRaw(dataset.agents);
    this.cachedEndpointSummary = buildEndpointSummaryFromAgents(dataset.agents);
  }

  private getDatasetTag(dataset: WazuhDemoDataset): string {
    return dataset.metadata.origin === 'anonymized-replay'
      ? `Anonymized Replay (${dataset.metadata.label})`
      : `Local Demo Dataset (${dataset.metadata.label})`;
  }

  async fetchSocOverview(
    rawTimeRange: TimeRangeOption = '24h',
    signal?: AbortSignal,
  ): Promise<SocOverviewSnapshot> {
    throwIfAborted(signal);
    const timeRange = parseTimeRangeOption(rawTimeRange);
    const nowDate = this.now();
    const checkedAt = nowDate.toISOString();

    if (!this.dataset) {
      return {
        connection: buildUnconfiguredConnection('manager', checkedAt),
        indexerConnection: buildUnconfiguredConnection('indexer', checkedAt),
        totalAlerts: null,
        severitySummary: createUnavailableSeveritySummary(),
        alertTrend: buildEmptyAlertTrend(timeRange, nowDate, null),
        endpointSummary: createUnavailableEndpointSummary(),
        infrastructureNodes:
          createUnverifiedInfrastructureNodes(UNCONFIGURED_DETAIL),
        monitoredEndpoints: [],
        plannedVlans: PLANNED_PACKET_TRACER_VLANS.map((v) => ({ ...v })),
        recentAlerts: [],
      };
    }

    const dataset = this.dataset;
    const tag = this.getDatasetTag(dataset);

    const { endpoints } =
      this.cachedEndpointsResult ?? buildEndpointsListFromRaw(dataset.agents);
    const monitoredEndpoints: MonitoredEndpoint[] = endpoints.map((ep) => ({
      id: ep.id,
      name: ep.name,
      status: ep.status,
    }));
    const endpointSummary =
      this.cachedEndpointSummary ?? buildEndpointSummaryFromAgents(dataset.agents);
    const hasZeroAgents =
      (endpointSummary.total ?? 0) === 0 && monitoredEndpoints.length === 0;

    const connection: ConnectionStatus = hasZeroAgents
      ? {
          connected: true,
          state: 'no_data',
          label: 'Demo Mode (0 Agents)',
          detail: `${tag} · No monitored agents present in dataset`,
          lastChecked: checkedAt,
        }
      : {
          connected: true,
          state: 'demo',
          label: 'Demo Mode',
          detail: `${tag} · ${endpointSummary.active ?? 0}/${endpointSummary.total ?? 0} simulated lab agents · Local processing only (no external Wazuh Manager connection)`,
          lastChecked: checkedAt,
        };

    const infrastructureNodes = buildInfrastructureNodesFromAgents(
      monitoredEndpoints,
      {
        managerStatusLabel: 'Demo Dataset',
        managerStatusNote: `${tag} · Represented Wazuh Manager schema (no external lab connection)`,
      },
    ).map((node) =>
      node.type === 'wazuh-server'
        ? node
        : {
            ...node,
            statusLabel:
              node.agentStatus === 'active'
                ? 'Active (Demo)'
                : (node.statusLabel ?? 'Simulated'),
            statusNote: `${tag} · Simulated endpoint state based on Wazuh agent schema (not live keep-alive telemetry)`,
          },
    );

    const monitoredWindowHits = filterAlertHitsByTimeRange(
      this.cachedMonitoredAlerts,
      timeRange,
      nowDate,
    );
    const severitySummary = aggregateAlertsBySeverity(monitoredWindowHits);
    const totalAlerts = monitoredWindowHits.length;
    const alertTrend = buildAlertTrendFromHits(
      this.cachedMonitoredAlerts,
      timeRange,
      nowDate,
    );
    const recentAlerts = buildRecentAlertsFromHits(monitoredWindowHits);

    const indexerConnection: ConnectionStatus =
      totalAlerts === 0
        ? {
            connected: true,
            state: 'no_data',
            label: 'Dataset: 0 Alerts',
            detail: `${tag} · 0 alerts in selected time range`,
            lastChecked: checkedAt,
          }
        : {
            connected: true,
            state: 'demo',
            label: 'Dataset: Local (30d)',
            detail: `${tag} · ${totalAlerts.toLocaleString('en-US')} deterministic alerts in range · Processed locally in-browser (not live OpenSearch telemetry)`,
            lastChecked: checkedAt,
          };

    return {
      connection,
      indexerConnection,
      totalAlerts,
      severitySummary,
      alertTrend,
      endpointSummary,
      infrastructureNodes,
      monitoredEndpoints,
      plannedVlans: PLANNED_PACKET_TRACER_VLANS.map((v) => ({ ...v })),
      recentAlerts,
    };
  }

  async fetchPaginatedAlerts(
    params: AlertsFilterParams,
    signal?: AbortSignal,
  ): Promise<AlertsModuleApiResponse> {
    throwIfAborted(signal);
    const nowDate = this.now();
    const checkedAt = nowDate.toISOString();
    const validatedFilters = validateAlertsFilterParams(params);

    if (!this.dataset) {
      return {
        indexerConnection: buildUnconfiguredConnection('indexer', checkedAt),
        filters: validatedFilters,
        severitySummary: createUnavailableSeveritySummary(),
        availableAgents:
          validatedFilters.agent !== 'all' ? [validatedFilters.agent] : [],
        alerts: [],
        pagination: {
          page: validatedFilters.page,
          pageSize: validatedFilters.pageSize,
          totalItems: 0,
          totalPages: 1,
          maxResultWindow: MAX_OPENSEARCH_RESULT_WINDOW,
          windowCapped: false,
        },
      };
    }

    const result = queryPaginatedAlertsFromHits(
      this.cachedMonitoredAlerts,
      validatedFilters,
      nowDate,
    );
    const tag = this.getDatasetTag(this.dataset);
    const hasActiveFilter =
      result.filters.severity !== 'all' ||
      result.filters.agent !== 'all' ||
      Boolean(result.filters.search);

    const indexerConnection: ConnectionStatus =
      result.pagination.totalItems === 0 && !hasActiveFilter
        ? {
            connected: true,
            state: 'no_data',
            label: 'Dataset: 0 Alerts',
            detail: `${tag} · 0 monitored-agent alerts in range`,
            lastChecked: checkedAt,
          }
        : {
            connected: true,
            state: 'demo',
            label: 'Dataset: Local (30d)',
            detail: `${tag} · ${result.pagination.totalItems.toLocaleString('en-US')} matching demo events (local processing)`,
            lastChecked: checkedAt,
          };

    return {
      indexerConnection,
      filters: result.filters,
      severitySummary: result.severitySummary,
      availableAgents: result.availableAgents,
      alerts: result.alerts,
      pagination: result.pagination,
      partialFailure: false,
    };
  }

  async exportAlertsCsv(
    params: Pick<AlertsFilterParams, 'range' | 'severity' | 'agent' | 'search'>,
  ): Promise<AlertsCsvExportResult> {
    if (!this.dataset) {
      throw new DemoProviderNotReadyError(
        'Demo mode CSV export is unavailable: deterministic demonstration dataset is not loaded.',
      );
    }

    const nowDate = this.now();
    const result = queryPaginatedAlertsFromHits(
      this.cachedMonitoredAlerts,
      {
        ...params,
        page: 1,
        pageSize: MAX_CSV_EXPORT_RECORDS,
      },
      nowDate,
    );
    const records = result.allMatchingRecords.slice(0, MAX_CSV_EXPORT_RECORDS);
    const csv = buildSafeAlertsCsv(records);

    return {
      csv,
      exportedCount: records.length,
      totalMatching: result.pagination.totalItems,
      exportLimit: MAX_CSV_EXPORT_RECORDS,
    };
  }

  async fetchEndpointsInventory(
    signal?: AbortSignal,
  ): Promise<EndpointsModuleApiResponse> {
    throwIfAborted(signal);
    const checkedAt = this.now().toISOString();

    if (!this.dataset) {
      return {
        connection: buildUnconfiguredConnection('manager', checkedAt),
        endpointSummary: createUnavailableEndpointSummary(),
        endpoints: [],
        availableOsList: [],
      };
    }

    const { endpoints, availableOsList } =
      this.cachedEndpointsResult ??
      buildEndpointsListFromRaw(this.dataset.agents);
    const endpointSummary =
      this.cachedEndpointSummary ??
      buildEndpointSummaryFromAgents(this.dataset.agents);
    const tag = this.getDatasetTag(this.dataset);

    const connection: ConnectionStatus =
      endpoints.length === 0
        ? {
            connected: true,
            state: 'no_data',
            label: 'Demo Mode (0 Agents)',
            detail: `${tag} · No monitored agents in dataset`,
            lastChecked: checkedAt,
          }
        : {
            connected: true,
            state: 'demo',
            label: 'Demo Mode',
            detail: `${tag} · ${endpoints.length} simulated lab endpoints based on Wazuh Manager schema (no external connection)`,
            lastChecked: checkedAt,
          };

    return {
      connection,
      endpointSummary,
      endpoints,
      availableOsList,
    };
  }

  async fetchEndpointAlerts(
    agentId: string,
    rawTimeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<EndpointAlertsApiResponse> {
    throwIfAborted(signal);
    const timeRange = parseTimeRangeOption(rawTimeRange);
    const nowDate = this.now();
    const checkedAt = nowDate.toISOString();
    const trimmedId = agentId.trim();

    if (!this.dataset) {
      return {
        indexerConnection: buildUnconfiguredConnection('indexer', checkedAt),
        agentId: trimmedId,
        timeRange,
        totalAlerts: null,
        severitySummary: createUnavailableSeveritySummary(),
        recentAlerts: [],
      };
    }

    if (!isValidEndpointAgentId(trimmedId)) {
      return {
        indexerConnection: {
          connected: false,
          state: 'invalid_response',
          label: 'Dataset: Invalid Query',
          detail:
            'Invalid or excluded agent ID parameter for endpoint alert query.',
          lastChecked: checkedAt,
        },
        agentId: trimmedId,
        timeRange,
        totalAlerts: null,
        severitySummary: createUnavailableSeveritySummary(),
        recentAlerts: [],
      };
    }

    const result = queryEndpointAlertsFromHits(
      this.cachedMonitoredAlerts,
      trimmedId,
      timeRange,
      nowDate,
    );
    const tag = this.getDatasetTag(this.dataset);

    return {
      indexerConnection:
        result.totalAlerts === 0
          ? {
              connected: true,
              state: 'no_data',
              label: 'Dataset: 0 Alerts',
              detail: `${tag} · 0 alerts for agent #${trimmedId} in selected time range`,
              lastChecked: checkedAt,
            }
          : {
              connected: true,
              state: 'demo',
              label: 'Dataset: Local (30d)',
              detail: `${tag} · ${result.totalAlerts.toLocaleString('en-US')} demo alerts for agent #${trimmedId}`,
              lastChecked: checkedAt,
            },
      agentId: trimmedId,
      timeRange,
      totalAlerts: result.totalAlerts,
      severitySummary: result.severitySummary,
      recentAlerts: result.recentAlerts,
    };
  }

  async fetchNetworkLiveSnapshot(
    rawTimeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<NetworkLiveApiResponse> {
    throwIfAborted(signal);
    const timeRange = parseTimeRangeOption(rawTimeRange);
    const nowDate = this.now();
    const checkedAt = nowDate.toISOString();

    if (!this.dataset) {
      return {
        managerConnection: buildUnconfiguredConnection('manager', checkedAt),
        indexerConnection: buildUnconfiguredConnection('indexer', checkedAt),
        timeRange,
        endpoints: [],
        agentAlertCounts: {},
        totalAlertsInRange: null,
      };
    }

    const { endpoints } =
      this.cachedEndpointsResult ??
      buildEndpointsListFromRaw(this.dataset.agents);
    const { agentAlertCounts, totalAlertsInRange } =
      aggregatePerAgentAlertsFromHits(
        this.cachedMonitoredAlerts,
        timeRange,
        nowDate,
      );
    const tag = this.getDatasetTag(this.dataset);

    return {
      managerConnection: {
        connected: true,
        state: endpoints.length > 0 ? 'demo' : 'no_data',
        label: 'Demo Mode',
        detail: `${tag} · Represented VirtualBox lab state from local dataset (no external Manager connection)`,
        lastChecked: checkedAt,
      },
      indexerConnection: {
        connected: true,
        state: totalAlertsInRange > 0 ? 'demo' : 'no_data',
        label:
          totalAlertsInRange > 0
            ? 'Dataset: Local (30d)'
            : 'Dataset: 0 Alerts',
        detail: `${tag} · ${totalAlertsInRange.toLocaleString('en-US')} demo alerts in range`,
        lastChecked: checkedAt,
      },
      timeRange,
      endpoints,
      agentAlertCounts,
      totalAlertsInRange,
    };
  }

  async fetchInvestigationEvidence(
    refs: string[],
    signal?: AbortSignal,
  ): Promise<InvestigationEvidenceApiResponse> {
    throwIfAborted(signal);
    const checkedAt = this.now().toISOString();

    const validation = validateEvidenceRefs(refs.join(','));
    if (!validation.valid) {
      return {
        indexerConnection: {
          connected: false,
          state: 'invalid_response',
          label: 'Dataset: Invalid Query',
          detail: `Invalid alert reference identifier "${validation.invalidToken.slice(0, 24)}".`,
          lastChecked: checkedAt,
        },
        requestedRefs: [],
        evidence: [],
        missingRefs: [],
      };
    }

    const requestedRefs = validation.refs;

    if (!this.dataset) {
      return {
        indexerConnection: buildUnconfiguredConnection('indexer', checkedAt),
        requestedRefs,
        evidence: [],
        missingRefs: [],
      };
    }

    if (requestedRefs.length === 0) {
      return {
        indexerConnection: {
          connected: true,
          state: 'no_data',
          label: 'Dataset: Local (30d)',
          detail: 'No alert references attached to this investigation.',
          lastChecked: checkedAt,
        },
        requestedRefs: [],
        evidence: [],
        missingRefs: [],
      };
    }

    const { evidence, missingRefs } = lookupEvidenceFromHits(
      this.dataset.alerts,
      requestedRefs,
    );
    const tag = this.getDatasetTag(this.dataset);

    return {
      indexerConnection: {
        connected: true,
        state: evidence.length > 0 ? 'demo' : 'no_data',
        label: 'Dataset: Local (30d)',
        detail: `${tag} · Resolved ${evidence.length} of ${requestedRefs.length} referenced alert records locally`,
        lastChecked: checkedAt,
      },
      requestedRefs,
      evidence,
      missingRefs,
      partialFailure: false,
    };
  }

  async fetchSystemDiagnostics(
    signal?: AbortSignal,
  ): Promise<SystemDiagnosticsApiResponse> {
    throwIfAborted(signal);
    const checkedAt = this.now().toISOString();
    const appVersion = resolveAppVersion();

    if (!this.dataset) {
      return {
        dataMode: 'demo',
        checkedAt,
        backend: {
          status: 'unreachable',
          address: 'Local Browser Runtime (Demo dataset unconfigured)',
          appVersion,
          nodeVersion: 'Static SPA (In-Browser)',
          lastChecked: checkedAt,
        },
        wazuhManager: {
          connection: buildUnconfiguredConnection('manager', checkedAt),
          configuredUrl: null,
          tlsVerification: 'Not applicable (Demo dataset not loaded)',
          latencyMs: null,
          agentSummary: createUnavailableEndpointSummary(),
        },
        wazuhIndexer: {
          connection: buildUnconfiguredConnection('indexer', checkedAt),
          configuredUrl: null,
          indexPattern: null,
          tlsVerification: 'Not applicable (Demo dataset not loaded)',
          latencyMs: null,
          indexedAlertsTotal: null,
        },
        securityChecks: {
          loopbackOnlyBff: false,
          globalTlsBypassDisabled: false,
          managerTlsConfigured: false,
          indexerTlsConfigured: false,
          indexerPatternRestricted: false,
          frontendAuthImplemented: false,
        },
      };
    }

    const tag = this.getDatasetTag(this.dataset);
    const agentSummary =
      this.cachedEndpointSummary ??
      buildEndpointSummaryFromAgents(this.dataset.agents);
    const monitoredAlertsTotal = this.cachedMonitoredAlerts.length;

    return {
      dataMode: 'demo',
      checkedAt,
      backend: {
        status: 'online',
        address: 'Browser Runtime (No BFF)',
        appVersion,
        nodeVersion: 'Static SPA (In-Browser)',
        lastChecked: checkedAt,
      },
      wazuhManager: {
        connection: {
          connected: true,
          state: 'demo',
          label: 'Demo Dataset',
          detail: `${tag} · ${agentSummary.active ?? 0}/${agentSummary.total ?? 0} simulated lab agents · No external Manager connection`,
          lastChecked: checkedAt,
        },
        configuredUrl: 'Local dataset (in-browser)',
        tlsVerification: 'Not applicable (local execution)',
        latencyMs: null,
        agentSummary,
      },
      wazuhIndexer: {
        connection: {
          connected: true,
          state: monitoredAlertsTotal > 0 ? 'demo' : 'no_data',
          label:
            monitoredAlertsTotal > 0 ? 'Local Dataset' : 'Dataset: 0 Alerts',
          detail: `${tag} · ${monitoredAlertsTotal.toLocaleString('en-US')} deterministic alerts loaded locally · No external OpenSearch or SSH tunnel`,
          lastChecked: checkedAt,
        },
        configuredUrl: 'Local dataset (in-browser)',
        indexPattern: 'wazuh-alerts-* (demo schema)',
        tlsVerification: 'Not applicable (local execution)',
        latencyMs: null,
        indexedAlertsTotal: monitoredAlertsTotal,
      },
      securityChecks: {
        loopbackOnlyBff: false,
        globalTlsBypassDisabled: false,
        managerTlsConfigured: false,
        indexerTlsConfigured: false,
        indexerPatternRestricted: true,
        frontendAuthImplemented: false,
      },
    };
  }
}
