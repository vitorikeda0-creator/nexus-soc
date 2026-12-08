import {
  BASE_LAB_INFRASTRUCTURE_NODES,
  PLANNED_PACKET_TRACER_VLANS,
  createUnavailableEndpointSummary,
} from '../../domain/endpointsDomain.ts';
import { createUnavailableSeveritySummary } from '../../domain/severityAggregation.ts';
import type {
  AlertTrendPoint,
  AlertsFilterParams,
  AlertsModuleApiResponse,
  ConnectionStatus,
  EndpointAlertsApiResponse,
  EndpointsModuleApiResponse,
  InvestigationEvidenceApiResponse,
  NetworkLiveApiResponse,
  OverviewAgentsApiResponse,
  OverviewAlertsApiResponse,
  SocOverviewSnapshot,
  SystemDiagnosticsApiResponse,
  TimeRangeOption,
} from '../../types/soc.ts';
import type { AlertsCsvExportResult, SocDataProvider } from './types.ts';

function buildFallbackTrendTimeline(
  timeRange: TimeRangeOption,
): AlertTrendPoint[] {
  if (timeRange === '7d') {
    return Array.from({ length: 7 }, (_, idx) => ({
      hour: `D-${6 - idx}`,
      count: null,
    }));
  }
  if (timeRange === '30d') {
    return Array.from({ length: 10 }, (_, idx) => ({
      hour: `D-${(9 - idx) * 3}`,
      count: null,
    }));
  }
  return [
    { hour: '00h', count: null },
    { hour: '03h', count: null },
    { hour: '06h', count: null },
    { hour: '09h', count: null },
    { hour: '12h', count: null },
    { hour: '15h', count: null },
    { hour: '18h', count: null },
    { hour: '21h', count: null },
  ];
}

function isAbortError(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) {
    return true;
  }
  return error instanceof DOMException && error.name === 'AbortError';
}

export interface LiveBffSocProviderOptions {
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

/**
 * Live data provider communicating strictly with the local loopback BFF (/api/*).
 * Preserves original error semantics, AbortSignal cancellation, and zero-credential
 * browser isolation. Never falls back to simulated data.
 */
export class LiveBffSocProvider implements SocDataProvider {
  readonly mode = 'live' as const;
  readonly label = 'Live Loopback BFF (Wazuh Manager & Indexer)';

  private readonly fetchFn: typeof fetch;
  private readonly now: () => Date;

  constructor(options: LiveBffSocProviderOptions = {}) {
    this.fetchFn = options.fetchImpl ?? ((...args) => fetch(...args));
    this.now = options.now ?? (() => new Date());
  }

  private async fetchAgentsPart(
    signal?: AbortSignal,
  ): Promise<OverviewAgentsApiResponse> {
    try {
      const response = await this.fetchFn('/api/overview/agents', {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal,
      });

      if (!response.ok) {
        throw new Error(
          `BFF /api/overview/agents returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<OverviewAgentsApiResponse>;
      if (
        !payload ||
        !payload.connection ||
        !payload.endpointSummary ||
        !Array.isArray(payload.infrastructureNodes)
      ) {
        throw new Error('Malformed BFF agent overview response');
      }

      return {
        connection: payload.connection,
        endpointSummary: payload.endpointSummary,
        infrastructureNodes: payload.infrastructureNodes,
        monitoredEndpoints: Array.isArray(payload.monitoredEndpoints)
          ? payload.monitoredEndpoints
          : [],
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        connection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Wazuh: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: this.now().toISOString(),
        },
        endpointSummary: createUnavailableEndpointSummary(),
        infrastructureNodes: BASE_LAB_INFRASTRUCTURE_NODES.map((node) => ({
          ...node,
        })),
        monitoredEndpoints: [],
      };
    }
  }

  private async fetchAlertsPart(
    timeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<OverviewAlertsApiResponse> {
    try {
      const response = await this.fetchFn(
        `/api/overview/alerts?range=${encodeURIComponent(timeRange)}`,
        {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal,
        },
      );

      if (!response.ok) {
        throw new Error(
          `BFF /api/overview/alerts returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<OverviewAlertsApiResponse>;
      if (
        !payload ||
        !payload.indexerConnection ||
        !payload.severitySummary ||
        !Array.isArray(payload.alertTrend) ||
        !Array.isArray(payload.recentAlerts)
      ) {
        throw new Error('Malformed BFF alert overview response');
      }

      return {
        indexerConnection: payload.indexerConnection,
        timeRange: payload.timeRange ?? timeRange,
        totalAlerts:
          typeof payload.totalAlerts === 'number' ? payload.totalAlerts : null,
        severitySummary: payload.severitySummary,
        alertTrend: payload.alertTrend,
        recentAlerts: payload.recentAlerts,
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      const fallbackConnection: ConnectionStatus = {
        connected: false,
        state: 'bff_unreachable',
        label: 'Indexer: Not Connected',
        detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
        lastChecked: this.now().toISOString(),
      };

      return {
        indexerConnection: fallbackConnection,
        timeRange,
        totalAlerts: null,
        severitySummary: createUnavailableSeveritySummary(),
        alertTrend: buildFallbackTrendTimeline(timeRange),
        recentAlerts: [],
      };
    }
  }

  async fetchSocOverview(
    timeRange: TimeRangeOption = '24h',
    signal?: AbortSignal,
  ): Promise<SocOverviewSnapshot> {
    const [agentsPart, alertsPart] = await Promise.all([
      this.fetchAgentsPart(signal),
      this.fetchAlertsPart(timeRange, signal),
    ]);

    return {
      connection: agentsPart.connection,
      indexerConnection: alertsPart.indexerConnection,
      totalAlerts: alertsPart.totalAlerts,
      severitySummary: alertsPart.severitySummary,
      alertTrend: alertsPart.alertTrend,
      endpointSummary: agentsPart.endpointSummary,
      infrastructureNodes: agentsPart.infrastructureNodes,
      monitoredEndpoints: agentsPart.monitoredEndpoints,
      plannedVlans: PLANNED_PACKET_TRACER_VLANS.map((vlan) => ({ ...vlan })),
      recentAlerts: alertsPart.recentAlerts,
    };
  }

  async fetchPaginatedAlerts(
    params: AlertsFilterParams,
    signal?: AbortSignal,
  ): Promise<AlertsModuleApiResponse> {
    const query = new URLSearchParams({
      range: params.range,
      severity: params.severity,
      agent: params.agent,
      search: params.search,
      page: String(params.page),
      pageSize: String(params.pageSize),
    });

    try {
      const response = await this.fetchFn(`/api/alerts?${query.toString()}`, {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal,
      });

      if (!response.ok) {
        throw new Error(`BFF /api/alerts returned HTTP ${response.status}`);
      }

      const payload = (await response.json()) as Partial<AlertsModuleApiResponse>;
      if (
        !payload ||
        !payload.indexerConnection ||
        !payload.severitySummary ||
        !Array.isArray(payload.alerts) ||
        !payload.pagination
      ) {
        throw new Error('Malformed BFF paginated alerts response');
      }

      return {
        indexerConnection: payload.indexerConnection,
        filters: payload.filters ?? params,
        severitySummary: payload.severitySummary,
        availableAgents: Array.isArray(payload.availableAgents)
          ? payload.availableAgents
          : [],
        alerts: payload.alerts,
        pagination: payload.pagination,
        partialFailure: payload.partialFailure,
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        indexerConnection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Indexer: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: this.now().toISOString(),
        },
        filters: params,
        severitySummary: createUnavailableSeveritySummary(),
        availableAgents: [],
        alerts: [],
        pagination: {
          page: params.page,
          pageSize: params.pageSize,
          totalItems: 0,
          totalPages: 1,
          maxResultWindow: 10000,
          windowCapped: false,
        },
      };
    }
  }

  async exportAlertsCsv(
    params: Pick<AlertsFilterParams, 'range' | 'severity' | 'agent' | 'search'>,
  ): Promise<AlertsCsvExportResult> {
    const query = new URLSearchParams({
      range: params.range,
      severity: params.severity,
      agent: params.agent,
      search: params.search,
    });

    const response = await this.fetchFn(
      `/api/alerts/export?${query.toString()}`,
      {
        headers: { Accept: 'text/csv, application/json' },
        cache: 'no-store',
      },
    );

    if (!response.ok) {
      let errorDetail = `CSV export failed (HTTP ${response.status})`;
      try {
        const errJson = (await response.json()) as { error?: string };
        if (errJson?.error) {
          errorDetail = errJson.error;
        }
      } catch {
        // Ignore JSON parse error
      }
      throw new Error(errorDetail);
    }

    const csv = await response.text();
    const exportedCount = Number.parseInt(
      response.headers.get('X-Exported-Count') ?? '0',
      10,
    );
    const totalMatching = Number.parseInt(
      response.headers.get('X-Total-Matching') ?? '0',
      10,
    );
    const exportLimit = Number.parseInt(
      response.headers.get('X-Export-Limit') ?? '1000',
      10,
    );

    return {
      csv,
      exportedCount: Number.isFinite(exportedCount) ? exportedCount : 0,
      totalMatching: Number.isFinite(totalMatching) ? totalMatching : 0,
      exportLimit: Number.isFinite(exportLimit) ? exportLimit : 1000,
    };
  }

  async fetchEndpointsInventory(
    signal?: AbortSignal,
  ): Promise<EndpointsModuleApiResponse> {
    try {
      const response = await this.fetchFn('/api/endpoints', {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal,
      });

      if (!response.ok) {
        throw new Error(`BFF /api/endpoints returned HTTP ${response.status}`);
      }

      const payload =
        (await response.json()) as Partial<EndpointsModuleApiResponse>;
      if (
        !payload ||
        !payload.connection ||
        !payload.endpointSummary ||
        !Array.isArray(payload.endpoints)
      ) {
        throw new Error('Malformed BFF endpoints inventory response');
      }

      return {
        connection: payload.connection,
        endpointSummary: payload.endpointSummary,
        endpoints: payload.endpoints,
        availableOsList: Array.isArray(payload.availableOsList)
          ? payload.availableOsList
          : [],
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        connection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Wazuh: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: this.now().toISOString(),
        },
        endpointSummary: createUnavailableEndpointSummary(),
        endpoints: [],
        availableOsList: [],
      };
    }
  }

  async fetchEndpointAlerts(
    agentId: string,
    timeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<EndpointAlertsApiResponse> {
    const safeId = encodeURIComponent(agentId);
    const safeRange = encodeURIComponent(timeRange);

    try {
      const response = await this.fetchFn(
        `/api/endpoints/${safeId}/alerts?range=${safeRange}`,
        {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal,
        },
      );

      if (!response.ok) {
        throw new Error(
          `BFF /api/endpoints/${agentId}/alerts returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<EndpointAlertsApiResponse>;
      if (
        !payload ||
        !payload.indexerConnection ||
        !payload.severitySummary ||
        !Array.isArray(payload.recentAlerts)
      ) {
        throw new Error('Malformed BFF endpoint alerts response');
      }

      return {
        indexerConnection: payload.indexerConnection,
        agentId: payload.agentId ?? agentId,
        timeRange: payload.timeRange ?? timeRange,
        totalAlerts:
          typeof payload.totalAlerts === 'number' ? payload.totalAlerts : null,
        severitySummary: payload.severitySummary,
        recentAlerts: payload.recentAlerts,
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        indexerConnection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Indexer: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: this.now().toISOString(),
        },
        agentId,
        timeRange,
        totalAlerts: null,
        severitySummary: createUnavailableSeveritySummary(),
        recentAlerts: [],
      };
    }
  }

  async fetchNetworkLiveSnapshot(
    timeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<NetworkLiveApiResponse> {
    try {
      const response = await this.fetchFn(
        `/api/network/live?range=${encodeURIComponent(timeRange)}`,
        {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal,
        },
      );

      if (!response.ok) {
        throw new Error(
          `BFF /api/network/live returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<NetworkLiveApiResponse>;
      if (
        !payload ||
        !payload.managerConnection ||
        !payload.indexerConnection ||
        !Array.isArray(payload.endpoints)
      ) {
        throw new Error('Malformed BFF network live response');
      }

      return {
        managerConnection: payload.managerConnection,
        indexerConnection: payload.indexerConnection,
        timeRange: payload.timeRange ?? timeRange,
        endpoints: payload.endpoints,
        agentAlertCounts: payload.agentAlertCounts ?? {},
        totalAlertsInRange:
          typeof payload.totalAlertsInRange === 'number'
            ? payload.totalAlertsInRange
            : null,
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      const nowIso = this.now().toISOString();
      return {
        managerConnection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Wazuh: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: nowIso,
        },
        indexerConnection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Indexer: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: nowIso,
        },
        timeRange,
        endpoints: [],
        agentAlertCounts: {},
        totalAlertsInRange: null,
      };
    }
  }

  async fetchInvestigationEvidence(
    refs: string[],
    signal?: AbortSignal,
  ): Promise<InvestigationEvidenceApiResponse> {
    const uniqueRefs = Array.from(
      new Set(refs.map((item) => item.trim()).filter(Boolean)),
    ).slice(0, 50);

    if (uniqueRefs.length === 0) {
      return {
        indexerConnection: {
          connected: true,
          state: 'no_data',
          label: 'Indexer: Connected',
          detail: 'No alert references attached to this investigation.',
          lastChecked: this.now().toISOString(),
        },
        requestedRefs: [],
        evidence: [],
        missingRefs: [],
      };
    }

    const query = new URLSearchParams({
      refs: uniqueRefs.join(','),
    });

    try {
      const response = await this.fetchFn(
        `/api/investigations/evidence?${query.toString()}`,
        {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal,
        },
      );

      if (!response.ok) {
        throw new Error(
          `BFF /api/investigations/evidence returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<InvestigationEvidenceApiResponse>;
      if (
        !payload ||
        !payload.indexerConnection ||
        !Array.isArray(payload.evidence) ||
        !Array.isArray(payload.missingRefs)
      ) {
        throw new Error('Malformed BFF investigation evidence response');
      }

      return {
        indexerConnection: payload.indexerConnection,
        requestedRefs: Array.isArray(payload.requestedRefs)
          ? payload.requestedRefs
          : uniqueRefs,
        evidence: payload.evidence,
        missingRefs: payload.missingRefs,
        partialFailure: payload.partialFailure,
      };
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        indexerConnection: {
          connected: false,
          state: 'bff_unreachable',
          label: 'Indexer: Not Connected',
          detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
          lastChecked: this.now().toISOString(),
        },
        requestedRefs: uniqueRefs,
        evidence: [],
        missingRefs: [],
      };
    }
  }

  async fetchSystemDiagnostics(
    signal?: AbortSignal,
  ): Promise<SystemDiagnosticsApiResponse> {
    const nowIso = this.now().toISOString();
    try {
      const response = await this.fetchFn('/api/settings/diagnostics', {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal,
      });

      if (!response.ok) {
        throw new Error(
          `BFF /api/settings/diagnostics returned HTTP ${response.status}`,
        );
      }

      const payload =
        (await response.json()) as Partial<SystemDiagnosticsApiResponse>;
      if (
        !payload ||
        !payload.backend ||
        !payload.wazuhManager ||
        !payload.wazuhManager.connection ||
        !payload.wazuhIndexer ||
        !payload.wazuhIndexer.connection ||
        !payload.securityChecks
      ) {
        throw new Error('Malformed BFF system diagnostics response');
      }

      return payload as SystemDiagnosticsApiResponse;
    } catch (error) {
      if (isAbortError(error, signal)) {
        throw error;
      }
      return {
        checkedAt: nowIso,
        backend: {
          status: 'unreachable',
          address: 'http://127.0.0.1:3001',
          appVersion: null,
          nodeVersion: 'Unknown',
          lastChecked: nowIso,
        },
        wazuhManager: {
          connection: {
            connected: false,
            state: 'bff_unreachable',
            label: 'Wazuh: Not Connected',
            detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
            lastChecked: nowIso,
          },
          configuredUrl: null,
          tlsVerification: 'Unavailable (BFF unreachable)',
          latencyMs: null,
          agentSummary: createUnavailableEndpointSummary(),
        },
        wazuhIndexer: {
          connection: {
            connected: false,
            state: 'bff_unreachable',
            label: 'Indexer: Not Connected',
            detail: 'Integration backend (BFF) unreachable at 127.0.0.1:3001',
            lastChecked: nowIso,
          },
          configuredUrl: null,
          indexPattern: null,
          tlsVerification: 'Unavailable (BFF unreachable)',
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
  }
}

