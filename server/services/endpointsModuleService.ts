import {
  buildEndpointsListFromRaw,
  isValidEndpointAgentId,
  normalizeMonitoredEndpointDetail,
} from '../../src/domain/endpointsDomain.ts';
import { sumSeveritySummary } from '../../src/domain/severityAggregation.ts';
import type {
  ConnectionStatus,
  EndpointAlertsApiResponse,
  EndpointsModuleApiResponse,
  TimeRangeOption,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  buildEndpointSummary,
  createUnavailableEndpointSummary,
} from './agentOverviewService.ts';
import {
  buildSeveritySummaryFromSearch,
  createUnavailableSeveritySummary,
  parseTimeRangeOption,
} from './alertOverviewService.ts';
import { normalizeSecurityAlertHit } from './alertsModuleService.ts';
import {
  INDEXER_ERROR_STATE_MAP,
  MANAGER_ERROR_STATE_MAP,
  TIME_RANGE_DURATION_MS,
  buildMonitoredAgentScopeMustNot,
  buildSeverityRangeAgg,
  extractTotalHitsCount,
} from './indexerQueryHelpers.ts';

export { normalizeMonitoredEndpointDetail };

export function buildErrorEndpointsModuleResponse(
  error: unknown,
  checkedAt: string,
): EndpointsModuleApiResponse {
  const code: WazuhErrorCode =
    error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
  const mapping = MANAGER_ERROR_STATE_MAP[code];
  const detail =
    error instanceof Error
      ? error.message
      : 'Unexpected failure querying Wazuh Manager API.';

  return {
    connection: {
      connected: false,
      state: mapping.state,
      label: mapping.label,
      detail,
      lastChecked: checkedAt,
    },
    endpointSummary: createUnavailableEndpointSummary(),
    endpoints: [],
    availableOsList: [],
  };
}

export async function getEndpointsModuleSnapshot(
  client: WazuhApiClient,
  now: () => Date = () => new Date(),
): Promise<EndpointsModuleApiResponse> {
  const checkedAt = now().toISOString();

  try {
    const fetchAgentsPromise = client.getAgentsDetailed
      ? client.getAgentsDetailed()
      : client.getAgentsList();

    const [summaryResponse, agentsResponse] = await Promise.all([
      client.getAgentsSummaryStatus(),
      fetchAgentsPromise,
    ]);

    const endpointSummary = buildEndpointSummary(summaryResponse);
    const { endpoints, availableOsList } = buildEndpointsListFromRaw(
      agentsResponse.data.affected_items,
    );

    const hasZeroAgents =
      (endpointSummary.total ?? 0) === 0 && endpoints.length === 0;

    const connection: ConnectionStatus = hasZeroAgents
      ? {
        connected: true,
        state: 'no_data',
        label: 'Wazuh: No Agent Data',
        detail:
          'Authenticated with Wazuh Manager API, but no registered agents were returned.',
        lastChecked: checkedAt,
      }
      : {
        connected: true,
        state: 'connected',
        label: 'Wazuh: Connected',
        detail:
          'Wazuh REST API (192.168.56.40:55000) authenticated over TLS · Agents reported by Manager',
        lastChecked: checkedAt,
      };

    return {
      connection,
      endpointSummary,
      endpoints,
      availableOsList,
    };
  } catch (error) {
    return buildErrorEndpointsModuleResponse(error, checkedAt);
  }
}

export function validateEndpointAgentId(rawAgentId?: string | null): string {
  const trimmed = (rawAgentId ?? '').trim();
  if (!isValidEndpointAgentId(trimmed)) {
    throw new WazuhClientError(
      'INVALID_RESPONSE',
      'Invalid or excluded agent ID parameter for endpoint alert query.',
    );
  }
  return trimmed;
}

export function buildEndpointSpecificAlertsQuery(
  agentId: string,
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): Record<string, unknown> {
  const validatedId = validateEndpointAgentId(agentId);
  const endMs = nowDate.getTime();
  const startMs = endMs - TIME_RANGE_DURATION_MS[timeRange];
  const startIso = new Date(startMs).toISOString();
  const endIso = new Date(endMs).toISOString();

  return {
    from: 0,
    size: 10,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: [
      'id',
      'timestamp',
      '@timestamp',
      'rule.id',
      'rule.level',
      'rule.description',
      'rule.groups',
      'rule.firedtimes',
      'rule.mitre.id',
      'rule.mitre.tactic',
      'rule.mitre.technique',
      'agent.id',
      'agent.name',
      'agent.ip',
      'decoder.name',
      'location',
      'data.win.system.eventID',
    ],
    query: {
      bool: {
        filter: [
          {
            range: {
              timestamp: {
                gte: startIso,
                lte: endIso,
              },
            },
          },
          {
            term: {
              'agent.id': validatedId,
            },
          },
        ],
        must_not: buildMonitoredAgentScopeMustNot(),
      },
    },
    aggs: {
      by_severity: buildSeverityRangeAgg(),
    },
  };
}

export function buildErrorEndpointAlertsResponse(
  error: unknown,
  agentId: string,
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): EndpointAlertsApiResponse {
  const code: WazuhErrorCode =
    error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
  const mapping = INDEXER_ERROR_STATE_MAP[code];
  const detail =
    error instanceof Error
      ? error.message
      : 'Unexpected failure querying Wazuh Indexer for endpoint alerts.';

  return {
    indexerConnection: {
      connected: false,
      state: mapping.state,
      label: mapping.label,
      detail,
      lastChecked: nowDate.toISOString(),
    },
    agentId,
    timeRange,
    totalAlerts: null,
    severitySummary: createUnavailableSeveritySummary(),
    recentAlerts: [],
  };
}

export async function getEndpointAlertsSnapshot(
  indexerClient: WazuhIndexerSearchClient,
  rawAgentId: string,
  rawTimeRange?: string | null,
  now: () => Date = () => new Date(),
): Promise<EndpointAlertsApiResponse> {
  const nowDate = now();
  const checkedAt = nowDate.toISOString();
  const timeRange = parseTimeRangeOption(rawTimeRange);

  let agentId = (rawAgentId ?? '').trim();
  try {
    agentId = validateEndpointAgentId(rawAgentId);
    const queryBody = buildEndpointSpecificAlertsQuery(
      agentId,
      timeRange,
      nowDate,
    );
    const response = await indexerClient.searchAlerts(queryBody);

    const severitySummary = buildSeveritySummaryFromSearch(response);
    const totalAlerts = extractTotalHitsCount(
      response,
      sumSeveritySummary(severitySummary),
    );

    const recentAlerts = (response.hits?.hits ?? []).map(
      normalizeSecurityAlertHit,
    );

    const indexerConnection: ConnectionStatus =
      totalAlerts === 0
        ? {
          connected: true,
          state: 'no_data',
          label: 'Indexer: 0 Alerts',
          detail: `Wazuh Indexer connected · 0 alerts for agent #${agentId} in selected time range`,
          lastChecked: checkedAt,
        }
        : {
          connected: true,
          state: 'connected',
          label: 'Indexer: Connected',
          detail: `Wazuh Indexer connected · ${totalAlerts.toLocaleString('en-US')} alerts for agent #${agentId}`,
          lastChecked: checkedAt,
        };

    return {
      indexerConnection,
      agentId,
      timeRange,
      totalAlerts,
      severitySummary,
      recentAlerts,
    };
  } catch (error) {
    return buildErrorEndpointAlertsResponse(error, agentId, timeRange, nowDate);
  }
}
