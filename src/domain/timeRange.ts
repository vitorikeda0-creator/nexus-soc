import type { TimeRangeOption } from '../types/soc.ts';

/**
 * Wazuh Manager internal agent ID ('000').
 *
 * Monitored-agent modules (Overview, Alerts, Endpoints, Network) exclude
 * manager-generated events associated with agent ID '000' so alert volumes,
 * agent selectors, and endpoint breakdowns share an identical monitored-host scope.
 */
export const EXCLUDED_MANAGER_AGENT_ID = '000';

export interface TimeRangeWindowConfig {
  durationMs: number;
  stepMs: number;
  fixedInterval: '3h' | '1d';
  bucketCount: number;
}

export const TIME_RANGE_DURATION_MS: Record<TimeRangeOption, number> = {
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

export const TIME_RANGE_CONFIG: Record<TimeRangeOption, TimeRangeWindowConfig> = {
  '24h': {
    durationMs: TIME_RANGE_DURATION_MS['24h'],
    stepMs: 3 * 60 * 60 * 1000,
    fixedInterval: '3h',
    bucketCount: 8,
  },
  '7d': {
    durationMs: TIME_RANGE_DURATION_MS['7d'],
    stepMs: 24 * 60 * 60 * 1000,
    fixedInterval: '1d',
    bucketCount: 7,
  },
  '30d': {
    durationMs: TIME_RANGE_DURATION_MS['30d'],
    stepMs: 24 * 60 * 60 * 1000,
    fixedInterval: '1d',
    bucketCount: 30,
  },
};

export function parseTimeRangeOption(raw?: string | null): TimeRangeOption {
  if (raw === '24h' || raw === '7d' || raw === '30d') {
    return raw;
  }
  return '24h';
}

export function computeTimeRangeBounds(
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): {
  startMs: number;
  endMs: number;
  startIso: string;
  endIso: string;
} {
  const endMs = nowDate.getTime();
  const startMs = endMs - TIME_RANGE_DURATION_MS[timeRange];
  return {
    startMs,
    endMs,
    startIso: new Date(startMs).toISOString(),
    endIso: new Date(endMs).toISOString(),
  };
}

export function formatBucketLabel(
  epochMs: number,
  timeRange: TimeRangeOption,
): string {
  const date = new Date(epochMs);
  if (timeRange === '24h') {
    const hours = String(date.getUTCHours()).padStart(2, '0');
    return `${hours}h`;
  }
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, '0');
  return `${day}/${month}`;
}

export function parseRawTimestampMs(rawTimestamp?: string | null): number | null {
  if (!rawTimestamp) {
    return null;
  }
  const normalized = rawTimestamp.trim().replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const parsed = Date.parse(normalized);
  return Number.isNaN(parsed) ? null : parsed;
}

export function formatAlertTimestamp(rawTimestamp?: string): string {
  if (!rawTimestamp) {
    return '—';
  }
  const normalized = rawTimestamp.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return rawTimestamp;
  }
  const year = parsed.getUTCFullYear();
  const month = String(parsed.getUTCMonth() + 1).padStart(2, '0');
  const day = String(parsed.getUTCDate()).padStart(2, '0');
  const hours = String(parsed.getUTCHours()).padStart(2, '0');
  const minutes = String(parsed.getUTCMinutes()).padStart(2, '0');
  const seconds = String(parsed.getUTCSeconds()).padStart(2, '0');
  return `${year}-${month}-${day} ${hours}:${minutes}:${seconds} UTC`;
}

export function cleanOptionalString(value: unknown): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed ? trimmed : null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

export function cleanStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .map((item) => (typeof item === 'string' ? item.trim() : ''))
    .filter(Boolean);
}

export function isMonitoredAgentId(agentId?: string | null): boolean {
  const trimmed = cleanOptionalString(agentId);
  return trimmed !== EXCLUDED_MANAGER_AGENT_ID;
}

