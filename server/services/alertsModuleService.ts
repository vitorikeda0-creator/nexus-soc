import { NEXUS_SEVERITY_RANGES } from '../../src/config/severityClassification.ts';
import {
  ALLOWED_SOURCE_FIELDS,
  DEFAULT_ALERTS_PAGE_SIZE,
  MAX_ALERTS_PAGE_SIZE,
  MAX_CSV_EXPORT_RECORDS,
  MAX_OPENSEARCH_RESULT_WINDOW,
  buildSafeAlertsCsv,
  normalizeSecurityAlertHit,
  sanitizeCsvCell,
  validateAlertsFilterParams,
  type RawAlertsQueryParams,
} from '../../src/domain/alertsDomain.ts';
import { sumSeveritySummary } from '../../src/domain/severityAggregation.ts';
import type {
  AlertsFilterParams,
  AlertsModuleApiResponse,
  ConnectionStatus,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import { createUnavailableSeveritySummary } from './alertOverviewService.ts';
import {
  INDEXER_ERROR_STATE_MAP,
  TIME_RANGE_DURATION_MS,
  buildMonitoredAgentScopeMustNot,
  buildSeverityRangeAgg,
  extractTotalHitsCount,
  mapSeverityBucketsToSummary,
} from './indexerQueryHelpers.ts';

export {
  ALLOWED_SOURCE_FIELDS,
  DEFAULT_ALERTS_PAGE_SIZE,
  MAX_ALERTS_PAGE_SIZE,
  MAX_CSV_EXPORT_RECORDS,
  MAX_OPENSEARCH_RESULT_WINDOW,
  buildSafeAlertsCsv,
  normalizeSecurityAlertHit,
  sanitizeCsvCell,
  validateAlertsFilterParams,
};
export type { RawAlertsQueryParams };

export function escapeOpenSearchWildcard(input: string): string {
  return input.replace(/[\\*?]/g, '\\$&');
}

function buildFilterClauses(
  filters: AlertsFilterParams,
  nowDate: Date,
): {
  timeRangeFilter: Record<string, unknown>;
  baseFilters: Record<string, unknown>[];
  tableFilters: Record<string, unknown>[];
  mustNotFilters: Record<string, unknown>[];
} {
  const endMs = nowDate.getTime();
  const startMs = endMs - TIME_RANGE_DURATION_MS[filters.range];
  const startIso = new Date(startMs).toISOString();
  const endIso = new Date(endMs).toISOString();

  const timeRangeFilter: Record<string, unknown> = {
    range: {
      timestamp: {
        gte: startIso,
        lte: endIso,
      },
    },
  };

  const baseFilters: Record<string, unknown>[] = [timeRangeFilter];

  if (filters.agent !== 'all') {
    baseFilters.push({
      bool: {
        should: [
          { term: { 'agent.name': filters.agent } },
          { term: { 'agent.id': filters.agent } },
        ],
        minimum_should_match: 1,
      },
    });
  }

  if (filters.search) {
    const escaped = escapeOpenSearchWildcard(filters.search);
    baseFilters.push({
      bool: {
        should: [
          {
            wildcard: {
              'rule.description': {
                value: `*${escaped}*`,
                case_insensitive: true,
              },
            },
          },
          {
            wildcard: {
              'rule.id': {
                value: `*${escaped}*`,
                case_insensitive: true,
              },
            },
          },
          {
            term: {
              'rule.id': filters.search,
            },
          },
        ],
        minimum_should_match: 1,
      },
    });
  }

  const tableFilters: Record<string, unknown>[] = [...baseFilters];
  if (filters.severity !== 'all') {
    const rangeSpec = NEXUS_SEVERITY_RANGES[filters.severity];
    tableFilters.push({
      range: {
        'rule.level': {
          gte: rangeSpec.minLevel,
          ...(rangeSpec.maxLevel !== null ? { lte: rangeSpec.maxLevel } : {}),
        },
      },
    });
  }

  return {
    timeRangeFilter,
    baseFilters,
    tableFilters,
    mustNotFilters: buildMonitoredAgentScopeMustNot(),
  };
}

export function buildPaginatedAlertsSearchQuery(
  filters: AlertsFilterParams,
  nowDate: Date = new Date(),
): Record<string, unknown> {
  const { timeRangeFilter, baseFilters, tableFilters, mustNotFilters } =
    buildFilterClauses(filters, nowDate);
  const fromOffset = Math.min(
    MAX_OPENSEARCH_RESULT_WINDOW - filters.pageSize,
    Math.max(0, (filters.page - 1) * filters.pageSize),
  );

  return {
    from: fromOffset,
    size: filters.pageSize,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: ALLOWED_SOURCE_FIELDS,
    query: {
      bool: {
        filter: tableFilters,
        must_not: mustNotFilters,
      },
    },
    aggs: {
      scoped_window: {
        global: {},
        aggs: {
          filtered: {
            filter: {
              bool: {
                filter: baseFilters,
                must_not: mustNotFilters,
              },
            },
            aggs: {
              by_severity: buildSeverityRangeAgg(),
            },
          },
          time_window_agents: {
            filter: {
              bool: {
                filter: [timeRangeFilter],
                must_not: mustNotFilters,
              },
            },
            aggs: {
              available_agents: {
                terms: {
                  field: 'agent.name',
                  size: 100,
                },
              },
            },
          },
        },
      },
    },
  };
}

export function buildAlertsExportSearchQuery(
  filters: AlertsFilterParams,
  nowDate: Date = new Date(),
): Record<string, unknown> {
  const { tableFilters, mustNotFilters } = buildFilterClauses(filters, nowDate);

  return {
    from: 0,
    size: MAX_CSV_EXPORT_RECORDS,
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
        filter: tableFilters,
        must_not: mustNotFilters,
      },
    },
  };
}

export function buildErrorAlertsModuleResponse(
  error: unknown,
  filters: AlertsFilterParams,
  nowDate: Date = new Date(),
): AlertsModuleApiResponse {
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
    filters,
    severitySummary: createUnavailableSeveritySummary(),
    availableAgents: filters.agent !== 'all' ? [filters.agent] : [],
    alerts: [],
    pagination: {
      page: filters.page,
      pageSize: filters.pageSize,
      totalItems: 0,
      totalPages: 1,
      maxResultWindow: MAX_OPENSEARCH_RESULT_WINDOW,
      windowCapped: false,
    },
  };
}

async function executePaginatedAlertsQuery(
  indexerClient: WazuhIndexerSearchClient,
  filters: AlertsFilterParams,
  nowDate: Date,
  clampedRetry: boolean,
): Promise<AlertsModuleApiResponse> {
  const checkedAt = nowDate.toISOString();
  const queryBody = buildPaginatedAlertsSearchQuery(filters, nowDate);
  const response = await indexerClient.searchAlerts(queryBody);

  const totalItems = extractTotalHitsCount(
    response,
    response.hits?.hits?.length ?? 0,
  );
  const boundedTotalItems = Math.min(totalItems, MAX_OPENSEARCH_RESULT_WINDOW);
  const totalPages = Math.max(
    1,
    Math.ceil(boundedTotalItems / filters.pageSize),
  );

  // If the requested page exceeded totalPages on a non-empty result set,
  // re-query the final valid page once so pagination.page matches returned hits.
  if (!clampedRetry && filters.page > totalPages && boundedTotalItems > 0) {
    return executePaginatedAlertsQuery(
      indexerClient,
      { ...filters, page: totalPages },
      nowDate,
      true,
    );
  }

  const windowCapped = totalItems > MAX_OPENSEARCH_RESULT_WINDOW;
  const scopedWindow = response.aggregations?.scoped_window;
  const severitySummary = mapSeverityBucketsToSummary(
    scopedWindow?.filtered?.by_severity?.buckets ?? [],
  );

  const agentSet = new Set<string>();
  const agentBuckets =
    scopedWindow?.time_window_agents?.available_agents?.buckets ??
    scopedWindow?.filtered?.available_agents?.buckets ??
    [];
  for (const bucket of agentBuckets) {
    if (typeof bucket.key === 'string' && bucket.key.trim()) {
      agentSet.add(bucket.key.trim());
    }
  }
  if (filters.agent !== 'all') {
    agentSet.add(filters.agent);
  }

  const alerts = (response.hits?.hits ?? []).map(normalizeSecurityAlertHit);
  const partialFailure = Boolean(
    response._shards && response._shards.failed > 0,
  );

  const totalAcrossSeverities = sumSeveritySummary(severitySummary);

  const hasActiveFilter =
    filters.severity !== 'all' ||
    filters.agent !== 'all' ||
    Boolean(filters.search);

  const indexerConnection: ConnectionStatus =
    totalItems === 0 && !hasActiveFilter && totalAcrossSeverities === 0
      ? {
          connected: true,
          state: 'no_data',
          label: 'Indexer: 0 Alerts',
          detail:
            'Wazuh Indexer connected (wazuh-alerts-*) · 0 monitored-agent alerts in range',
          lastChecked: checkedAt,
        }
      : {
          connected: true,
          state: 'connected',
          label: 'Indexer: Connected',
          detail: `Wazuh Indexer (127.0.0.1:19200) authenticated · ${totalItems.toLocaleString('en-US')} matching alerts`,
          lastChecked: checkedAt,
        };

  return {
    indexerConnection,
    filters,
    severitySummary,
    availableAgents: Array.from(agentSet).sort((a, b) => a.localeCompare(b)),
    alerts,
    pagination: {
      page: Math.min(filters.page, totalPages),
      pageSize: filters.pageSize,
      totalItems,
      totalPages,
      maxResultWindow: MAX_OPENSEARCH_RESULT_WINDOW,
      windowCapped,
    },
    partialFailure,
  };
}

export async function getPaginatedAlertsSnapshot(
  indexerClient: WazuhIndexerSearchClient,
  rawParams: RawAlertsQueryParams = {},
  now: () => Date = () => new Date(),
): Promise<AlertsModuleApiResponse> {
  const nowDate = now();
  const filters = validateAlertsFilterParams(rawParams);

  try {
    return await executePaginatedAlertsQuery(
      indexerClient,
      filters,
      nowDate,
      false,
    );
  } catch (error) {
    return buildErrorAlertsModuleResponse(error, filters, nowDate);
  }
}

export async function exportFilteredAlertsCsv(
  indexerClient: WazuhIndexerSearchClient,
  rawParams: RawAlertsQueryParams = {},
  now: () => Date = () => new Date(),
): Promise<{
  csv: string;
  exportedCount: number;
  totalMatching: number;
  limitReached: boolean;
}> {
  const nowDate = now();
  const filters = validateAlertsFilterParams(rawParams);
  const queryBody = buildAlertsExportSearchQuery(filters, nowDate);
  const response = await indexerClient.searchAlerts(queryBody);

  const totalMatching = extractTotalHitsCount(response, 0);
  const hits = (response.hits?.hits ?? []).slice(0, MAX_CSV_EXPORT_RECORDS);
  const records = hits.map(normalizeSecurityAlertHit);
  const csv = buildSafeAlertsCsv(records);

  return {
    csv,
    exportedCount: records.length,
    totalMatching,
    limitReached: totalMatching > MAX_CSV_EXPORT_RECORDS,
  };
}
