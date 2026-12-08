import { NEXUS_SEVERITY_RANGES } from '../../src/config/severityClassification.ts';
import {
  EXCLUDED_MANAGER_AGENT_ID,
  TIME_RANGE_DURATION_MS,
  cleanOptionalString,
} from '../../src/domain/timeRange.ts';
import {
  extractTotalHitsCount,
  mapSeverityBucketsToSummary,
} from '../../src/domain/severityAggregation.ts';
import type { WazuhConnectionState } from '../../src/types/soc.ts';
import type { WazuhErrorCode } from '../types/wazuh.ts';

export {
  EXCLUDED_MANAGER_AGENT_ID,
  TIME_RANGE_DURATION_MS,
  cleanOptionalString,
  extractTotalHitsCount,
  mapSeverityBucketsToSummary,
};

export const MANAGER_ERROR_STATE_MAP: Record<
  WazuhErrorCode,
  { state: WazuhConnectionState; label: string }
> = {
  UNCONFIGURED: { state: 'unconfigured', label: 'Wazuh: Unconfigured' },
  AUTH_ERROR: { state: 'auth_error', label: 'Wazuh: Auth Failed' },
  TLS_ERROR: { state: 'tls_error', label: 'Wazuh: TLS Error' },
  UNREACHABLE: { state: 'unreachable', label: 'Wazuh: Unreachable' },
  INVALID_RESPONSE: {
    state: 'invalid_response',
    label: 'Wazuh: Invalid Response',
  },
};

export const INDEXER_ERROR_STATE_MAP: Record<
  WazuhErrorCode,
  { state: WazuhConnectionState; label: string }
> = {
  UNCONFIGURED: { state: 'unconfigured', label: 'Indexer: Unconfigured' },
  AUTH_ERROR: { state: 'auth_error', label: 'Indexer: Auth Failed' },
  TLS_ERROR: { state: 'tls_error', label: 'Indexer: TLS Error' },
  UNREACHABLE: { state: 'unreachable', label: 'Indexer: Unreachable' },
  INVALID_RESPONSE: {
    state: 'invalid_response',
    label: 'Indexer: Invalid Response',
  },
};

/**
 * OpenSearch `bool.must_not` clause excluding Wazuh Manager (agent ID 000)
 * events so Indexer queries align strictly with monitored endpoints.
 */
export function buildMonitoredAgentScopeMustNot(): Record<string, unknown>[] {
  return [{ term: { 'agent.id': EXCLUDED_MANAGER_AGENT_ID } }];
}

export function buildSeverityRangeAgg(): Record<string, unknown> {
  const specs = [
    NEXUS_SEVERITY_RANGES.low,
    NEXUS_SEVERITY_RANGES.medium,
    NEXUS_SEVERITY_RANGES.high,
    NEXUS_SEVERITY_RANGES.critical,
  ];

  return {
    range: {
      field: 'rule.level',
      ranges: specs.map((spec) => ({
        key: spec.key,
        from: spec.openSearchFrom,
        ...(spec.openSearchTo !== undefined ? { to: spec.openSearchTo } : {}),
      })),
    },
  };
}
