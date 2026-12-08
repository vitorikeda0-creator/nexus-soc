import type {
  ConnectionStatus,
  NetworkAgentAlertMetrics,
  NetworkLiveApiResponse,
  TimeRangeOption,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import { parseTimeRangeOption } from './alertOverviewService.ts';
import { getEndpointsModuleSnapshot } from './endpointsModuleService.ts';
import {
  INDEXER_ERROR_STATE_MAP,
  TIME_RANGE_DURATION_MS,
  buildMonitoredAgentScopeMustNot,
  buildSeverityRangeAgg,
  extractTotalHitsCount,
  mapSeverityBucketsToSummary,
} from './indexerQueryHelpers.ts';

export function buildNetworkAgentAlertsQuery(
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): Record<string, unknown> {
  const endMs = nowDate.getTime();
  const startMs = endMs - TIME_RANGE_DURATION_MS[timeRange];

  return {
    size: 0,
    track_total_hits: true,
    query: {
      bool: {
        filter: [
          {
            range: {
              timestamp: {
                gte: new Date(startMs).toISOString(),
                lte: new Date(endMs).toISOString(),
              },
            },
          },
        ],
        must_not: buildMonitoredAgentScopeMustNot(),
      },
    },
    aggs: {
      by_agent: {
        terms: {
          field: 'agent.id',
          size: 250,
        },
        aggs: {
          by_severity: buildSeverityRangeAgg(),
        },
      },
    },
  };
}

async function fetchPerAgentAlertTelemetry(
  indexerClient: WazuhIndexerSearchClient,
  timeRange: TimeRangeOption,
  nowDate: Date,
): Promise<{
  indexerConnection: ConnectionStatus;
  agentAlertCounts: Record<string, NetworkAgentAlertMetrics>;
  totalAlertsInRange: number | null;
}> {
  const checkedAt = nowDate.toISOString();

  try {
    const queryBody = buildNetworkAgentAlertsQuery(timeRange, nowDate);
    const response = await indexerClient.searchAlerts(queryBody);

    const agentAlertCounts: Record<string, NetworkAgentAlertMetrics> = {};
    for (const bucket of response.aggregations?.by_agent?.buckets ?? []) {
      const agentId = typeof bucket.key === 'string' ? bucket.key.trim() : '';
      if (!agentId) continue;
      agentAlertCounts[agentId] = {
        total: Number(bucket.doc_count ?? 0),
        severity: mapSeverityBucketsToSummary(bucket.by_severity?.buckets ?? []),
      };
    }

    const totalAlertsInRange = extractTotalHitsCount(
      response,
      Object.values(agentAlertCounts).reduce((sum, item) => sum + item.total, 0),
    );

    const indexerConnection: ConnectionStatus =
      totalAlertsInRange === 0
        ? {
            connected: true,
            state: 'no_data',
            label: 'Indexer: 0 Alerts',
            detail:
              'Wazuh Indexer connected (wazuh-alerts-*) · 0 alerts in selected time range',
            lastChecked: checkedAt,
          }
        : {
            connected: true,
            state: 'connected',
            label: 'Indexer: Connected',
            detail: `Wazuh Indexer (127.0.0.1:19200) authenticated · ${totalAlertsInRange.toLocaleString('en-US')} alerts in range`,
            lastChecked: checkedAt,
          };

    return {
      indexerConnection,
      agentAlertCounts,
      totalAlertsInRange,
    };
  } catch (error) {
    const code: WazuhErrorCode =
      error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
    const mapping = INDEXER_ERROR_STATE_MAP[code];
    const detail =
      error instanceof Error
        ? error.message
        : 'Unexpected failure querying Wazuh Indexer.';

    return {
      indexerConnection: {
        connected: false,
        state: mapping.state,
        label: mapping.label,
        detail,
        lastChecked: checkedAt,
      },
      agentAlertCounts: {},
      totalAlertsInRange: null,
    };
  }
}

export async function getNetworkLiveSnapshot(
  managerClient: WazuhApiClient,
  indexerClient: WazuhIndexerSearchClient,
  rawRange?: string | null,
  now: () => Date = () => new Date(),
): Promise<NetworkLiveApiResponse> {
  const nowDate = now();
  const timeRange = parseTimeRangeOption(rawRange);

  const [endpointsResult, indexerResult] = await Promise.all([
    getEndpointsModuleSnapshot(managerClient, () => nowDate),
    fetchPerAgentAlertTelemetry(indexerClient, timeRange, nowDate),
  ]);

  return {
    managerConnection: endpointsResult.connection,
    indexerConnection: indexerResult.indexerConnection,
    timeRange,
    endpoints: endpointsResult.endpoints,
    agentAlertCounts: indexerResult.agentAlertCounts,
    totalAlertsInRange: indexerResult.totalAlertsInRange,
  };
}
