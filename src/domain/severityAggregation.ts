import {
  NEXUS_SEVERITY_RANGES,
  classifyWazuhRuleLevel,
} from '../config/severityClassification.ts';
import type { SeverityLevel, SeveritySummary } from '../types/soc.ts';
import type {
  WazuhIndexerHit,
  WazuhIndexerSearchResponse,
  WazuhIndexerSeverityBucket,
} from './wazuhTypes.ts';

export { NEXUS_SEVERITY_RANGES, classifyWazuhRuleLevel };
export type { SeverityRangeSpec } from '../config/severityClassification.ts';

export function createUnavailableSeveritySummary(): SeveritySummary {
  return {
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
}

export function createZeroSeveritySummary(): SeveritySummary {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  };
}

export function sumSeveritySummary(summary: SeveritySummary): number {
  return (
    (summary.critical ?? 0) +
    (summary.high ?? 0) +
    (summary.medium ?? 0) +
    (summary.low ?? 0)
  );
}

export function mapSeverityBucketsToSummary(
  buckets: WazuhIndexerSeverityBucket[] = [],
): SeveritySummary {
  const counts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const bucket of buckets) {
    const key = bucket.key as SeverityLevel;
    if (Object.prototype.hasOwnProperty.call(counts, key)) {
      counts[key] = Number(bucket.doc_count ?? 0);
    } else if (typeof bucket.from === 'number') {
      const mapped = classifyWazuhRuleLevel(bucket.from);
      counts[mapped] += Number(bucket.doc_count ?? 0);
    }
  }

  return {
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  };
}

export function aggregateAlertsBySeverity(
  hits: readonly WazuhIndexerHit[],
): SeveritySummary {
  const counts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const hit of hits) {
    const rawLevel = Number(hit._source?.rule?.level ?? 0);
    const ruleLevel =
      Number.isFinite(rawLevel) && rawLevel >= 0 ? rawLevel : 0;
    const severity = classifyWazuhRuleLevel(ruleLevel);
    counts[severity] += 1;
  }

  return {
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  };
}

export function extractTotalHitsCount(
  response: WazuhIndexerSearchResponse,
  fallback: number,
): number {
  const rawTotal = response.hits?.total;
  if (typeof rawTotal === 'number' && Number.isFinite(rawTotal)) {
    return rawTotal;
  }
  if (
    rawTotal &&
    typeof rawTotal === 'object' &&
    typeof rawTotal.value === 'number'
  ) {
    return rawTotal.value;
  }
  return fallback;
}

