import {
  buildAlertTrendFromBuckets,
  buildEmptyAlertTrend,
  buildRecentAlertsFromHits,
} from '../../src/domain/alertsDomain.ts';
import {
  createUnavailableSeveritySummary,
  sumSeveritySummary,
} from '../../src/domain/severityAggregation.ts';
import {
  TIME_RANGE_CONFIG,
  formatAlertTimestamp,
  formatBucketLabel,
  parseTimeRangeOption,
} from '../../src/domain/timeRange.ts';
import type {
  ConnectionStatus,
  OverviewAlertsApiResponse,
  SeveritySummary,
  TimeRangeOption,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
  type WazuhIndexerSearchResponse,
} from '../types/wazuh.ts';
import {
  INDEXER_ERROR_STATE_MAP,
  buildMonitoredAgentScopeMustNot,
  buildSeverityRangeAgg,
  extractTotalHitsCount,
  mapSeverityBucketsToSummary,
} from './indexerQueryHelpers.ts';

export {
  buildAlertTrendFromBuckets,
  buildEmptyAlertTrend,
  buildRecentAlertsFromHits,
  createUnavailableSeveritySummary,
  formatAlertTimestamp,
  formatBucketLabel,
  parseTimeRangeOption,
};

export function buildWazuhAlertSearchQuery(
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): Record<string, unknown> {
  const config = TIME_RANGE_CONFIG[timeRange];
  const endMs = nowDate.getTime();
  const startMs = endMs - config.durationMs;
  const startIso = new Date(startMs).toISOString();
  const endIso = new Date(endMs).toISOString();
  // Align date_histogram intervals to the exact rolling window start so 24h/7d/30d
  // produce exactly 8/7/30 equal buckets without dropping boundary events.
  const offsetMs = ((startMs % config.stepMs) + config.stepMs) % config.stepMs;
  const maxBoundIso = new Date(Math.max(startMs, endMs - 1)).toISOString();

  return {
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
      'agent.id',
      'agent.name',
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
        ],
        must_not: buildMonitoredAgentScopeMustNot(),
      },
    },
    aggs: {
      by_severity: buildSeverityRangeAgg(),
      alerts_over_time: {
        date_histogram: {
          field: 'timestamp',
          fixed_interval: config.fixedInterval,
          ...(offsetMs > 0 ? { offset: `${offsetMs}ms` } : {}),
          min_doc_count: 0,
          extended_bounds: {
            min: startIso,
            max: maxBoundIso,
          },
        },
      },
    },
  };
}

export function buildSeveritySummaryFromSearch(
  response: WazuhIndexerSearchResponse,
): SeveritySummary {
  return mapSeverityBucketsToSummary(
    response.aggregations?.by_severity?.buckets ?? [],
  );
}

function extractTotalHitsCountWithFallback(
  response: WazuhIndexerSearchResponse,
  severitySummary: SeveritySummary,
): number {
  return extractTotalHitsCount(response, sumSeveritySummary(severitySummary));
}

export function buildErrorAlertsOverviewResponse(
  error: unknown,
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): OverviewAlertsApiResponse {
  const code: WazuhErrorCode =
    error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
  const mapping = INDEXER_ERROR_STATE_MAP[code];
  const detail =
    error instanceof Error
      ? error.message
      : 'Unexpected failure querying Wazuh Indexer.';

  const indexerConnection: ConnectionStatus = {
    connected: false,
    state: mapping.state,
    label: mapping.label,
    detail,
    lastChecked: nowDate.toISOString(),
  };

  return {
    indexerConnection,
    timeRange,
    totalAlerts: null,
    severitySummary: createUnavailableSeveritySummary(),
    alertTrend: buildEmptyAlertTrend(timeRange, nowDate, null),
    recentAlerts: [],
  };
}

export async function getOverviewAlertsSnapshot(
  indexerClient: WazuhIndexerSearchClient,
  timeRange: TimeRangeOption = '24h',
  now: () => Date = () => new Date(),
): Promise<OverviewAlertsApiResponse> {
  const nowDate = now();
  const checkedAt = nowDate.toISOString();

  try {
    const queryBody = buildWazuhAlertSearchQuery(timeRange, nowDate);
    const searchResponse = await indexerClient.searchAlerts(queryBody);

    const severitySummary = buildSeveritySummaryFromSearch(searchResponse);
    const totalAlerts = extractTotalHitsCountWithFallback(
      searchResponse,
      severitySummary,
    );
    const alertTrend = buildAlertTrendFromBuckets(
      searchResponse.aggregations?.alerts_over_time?.buckets ?? [],
      timeRange,
      nowDate,
    );
    const recentAlerts = buildRecentAlertsFromHits(
      searchResponse.hits?.hits ?? [],
    );

    const indexerConnection: ConnectionStatus =
      totalAlerts === 0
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
            detail: `Wazuh Indexer (127.0.0.1:19200) authenticated · ${totalAlerts.toLocaleString('en-US')} alerts in range`,
            lastChecked: checkedAt,
          };

    return {
      indexerConnection,
      timeRange,
      totalAlerts,
      severitySummary,
      alertTrend,
      recentAlerts,
    };
  } catch (error) {
    return buildErrorAlertsOverviewResponse(error, timeRange, nowDate);
  }
}
