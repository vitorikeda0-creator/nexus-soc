import {
  NEXUS_SEVERITY_RANGES,
  classifyWazuhRuleLevel,
} from '../config/severityClassification.ts';
import type {
  AlertMitreMetadata,
  AlertNormalizedMetadata,
  AlertSeverityFilter,
  AlertTrendPoint,
  AlertsFilterParams,
  AlertsPaginationMeta,
  NetworkAgentAlertMetrics,
  RecentAlertItem,
  SecurityAlertRecord,
  SeveritySummary,
  TimeRangeOption,
} from '../types/soc.ts';
import {
  aggregateAlertsBySeverity,
  createZeroSeveritySummary,
} from './severityAggregation.ts';
import {
  TIME_RANGE_CONFIG,
  cleanOptionalString,
  cleanStringArray,
  computeTimeRangeBounds,
  formatAlertTimestamp,
  formatBucketLabel,
  isMonitoredAgentId,
  parseRawTimestampMs,
  parseTimeRangeOption,
} from './timeRange.ts';
import type {
  WazuhIndexerDateHistogramBucket,
  WazuhIndexerHit,
} from './wazuhTypes.ts';

export const DEFAULT_ALERTS_PAGE_SIZE = 25;
export const MAX_ALERTS_PAGE_SIZE = 100;
export const MAX_CSV_EXPORT_RECORDS = 1000;
export const MAX_OPENSEARCH_RESULT_WINDOW = 10000;
export const MAX_EVIDENCE_REFS_PER_QUERY = 50;

const VALID_SEVERITIES = new Set<AlertSeverityFilter>([
  'all',
  'critical',
  'high',
  'medium',
  'low',
]);

const VALID_EVIDENCE_REF_REGEX = /^[a-zA-Z0-9._:-]{1,96}$/;
const CSV_FORMULA_PREFIX_REGEX = /^[=+\-@\t\r\n|]/;

export const ALLOWED_SOURCE_FIELDS = [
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
  'rule.pci_dss',
  'rule.gdpr',
  'rule.nist_800_53',
  'agent.id',
  'agent.name',
  'agent.ip',
  'manager.name',
  'decoder.name',
  'location',
  'data.srcip',
  'data.dstip',
  'data.srcuser',
  'data.dstuser',
  'data.win.system.eventID',
  'data.win.system.channel',
  'data.win.system.providerName',
  'data.win.system.computer',
  'data.win.system.severityValue',
  'data.win.eventdata.targetUserName',
  'data.win.eventdata.subjectUserName',
  'data.win.eventdata.ipAddress',
  'data.win.eventdata.workstationName',
  'data.win.eventdata.logonType',
  'data.win.eventdata.processName',
  'data.win.eventdata.image',
  'syscheck.path',
  'syscheck.event',
];

export interface RawAlertsQueryParams {
  range?: string | null;
  severity?: string | null;
  agent?: string | null;
  search?: string | null;
  page?: string | number | null;
  pageSize?: string | number | null;
}

export function validateAlertsFilterParams(
  raw: RawAlertsQueryParams = {},
): AlertsFilterParams {
  const range = parseTimeRangeOption(raw.range);

  const rawSeverity = (raw.severity ?? 'all').trim().toLowerCase();
  const severity: AlertSeverityFilter = VALID_SEVERITIES.has(
    rawSeverity as AlertSeverityFilter,
  )
    ? (rawSeverity as AlertSeverityFilter)
    : 'all';

  const rawAgent = (raw.agent ?? 'all').trim();
  const sanitizedAgent = rawAgent
    .replace(/[^a-zA-Z0-9._ -]/g, '')
    .trim()
    .slice(0, 64);
  const agent =
    !sanitizedAgent || sanitizedAgent.toLowerCase() === 'all'
      ? 'all'
      : sanitizedAgent;

  const rawSearch = (raw.search ?? '')
    .replace(/[\x00-\x1F\x7F]/g, '')
    .trim()
    .slice(0, 120);

  const parsedPageSize =
    typeof raw.pageSize === 'number'
      ? raw.pageSize
      : Number.parseInt(String(raw.pageSize ?? DEFAULT_ALERTS_PAGE_SIZE), 10);
  const pageSize = Number.isInteger(parsedPageSize)
    ? Math.min(MAX_ALERTS_PAGE_SIZE, Math.max(1, parsedPageSize))
    : DEFAULT_ALERTS_PAGE_SIZE;

  const maxPageForWindow = Math.max(
    1,
    Math.floor(MAX_OPENSEARCH_RESULT_WINDOW / pageSize),
  );
  const parsedPage =
    typeof raw.page === 'number'
      ? raw.page
      : Number.parseInt(String(raw.page ?? 1), 10);
  const page = Number.isInteger(parsedPage)
    ? Math.min(maxPageForWindow, Math.max(1, parsedPage))
    : 1;

  return {
    range,
    severity,
    agent,
    search: rawSearch,
    page,
    pageSize,
  };
}

export function validateEvidenceRefs(
  rawRefs?: string | null,
): { valid: true; refs: string[] } | { valid: false; invalidToken: string } {
  if (!rawRefs || !rawRefs.trim()) {
    return { valid: true, refs: [] };
  }

  const tokens = rawRefs
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  const uniqueRefs: string[] = [];
  const seen = new Set<string>();

  for (const token of tokens) {
    if (!VALID_EVIDENCE_REF_REGEX.test(token)) {
      return { valid: false, invalidToken: token };
    }
    if (!seen.has(token)) {
      seen.add(token);
      uniqueRefs.push(token);
      if (uniqueRefs.length >= MAX_EVIDENCE_REFS_PER_QUERY) {
        break;
      }
    }
  }

  return { valid: true, refs: uniqueRefs };
}

function extractMitreMetadata(rawMitre?: {
  id?: string[];
  tactic?: string[];
  technique?: string[];
}): AlertMitreMetadata | null {
  if (!rawMitre) {
    return null;
  }
  const ids = cleanStringArray(rawMitre.id);
  const tactics = cleanStringArray(rawMitre.tactic);
  const techniques = cleanStringArray(rawMitre.technique);
  if (ids.length === 0 && tactics.length === 0 && techniques.length === 0) {
    return null;
  }
  return { ids, tactics, techniques };
}

function extractComplianceStandards(rule?: {
  pci_dss?: string[];
  gdpr?: string[];
  nist_800_53?: string[];
}): string[] {
  if (!rule) return [];
  const tags: string[] = [];
  for (const pci of cleanStringArray(rule.pci_dss).slice(0, 4)) {
    tags.push(`PCI-DSS ${pci}`);
  }
  for (const gdpr of cleanStringArray(rule.gdpr).slice(0, 4)) {
    tags.push(`GDPR ${gdpr}`);
  }
  for (const nist of cleanStringArray(rule.nist_800_53).slice(0, 4)) {
    tags.push(`NIST ${nist}`);
  }
  return tags;
}

export function normalizeSecurityAlertHit(
  hit: WazuhIndexerHit,
): SecurityAlertRecord {
  const source = hit._source ?? {};
  const rawLevel = Number(source.rule?.level ?? 0);
  const ruleLevel = Number.isFinite(rawLevel) && rawLevel >= 0 ? rawLevel : 0;
  const severity = classifyWazuhRuleLevel(ruleLevel);

  const rawTimestamp =
    cleanOptionalString(source.timestamp) ??
    cleanOptionalString(source['@timestamp']);
  const timestamp = formatAlertTimestamp(rawTimestamp ?? undefined);
  const ruleId = cleanOptionalString(source.rule?.id) ?? '—';
  const description =
    cleanOptionalString(source.rule?.description) ?? 'Wazuh security event';
  const agentName =
    cleanOptionalString(source.agent?.name) ??
    cleanOptionalString(source.agent?.id) ??
    'Unknown Agent';
  const agentId = cleanOptionalString(source.agent?.id);
  const agentIp = cleanOptionalString(source.agent?.ip);
  const windowsEventId = cleanOptionalString(source.data?.win?.system?.eventID);
  const mitre = extractMitreMetadata(source.rule?.mitre);

  const metadata: AlertNormalizedMetadata = {
    decoderName: cleanOptionalString(source.decoder?.name),
    location: cleanOptionalString(source.location),
    managerName: cleanOptionalString(source.manager?.name),
    ruleGroups: cleanStringArray(source.rule?.groups),
    ruleFiredTimes:
      typeof source.rule?.firedtimes === 'number' &&
      Number.isFinite(source.rule.firedtimes)
        ? source.rule.firedtimes
        : null,
    windowsChannel: cleanOptionalString(source.data?.win?.system?.channel),
    windowsProvider: cleanOptionalString(
      source.data?.win?.system?.providerName,
    ),
    windowsComputer: cleanOptionalString(source.data?.win?.system?.computer),
    windowsSeverity: cleanOptionalString(
      source.data?.win?.system?.severityValue,
    ),
    subjectUser:
      cleanOptionalString(source.data?.win?.eventdata?.subjectUserName) ??
      cleanOptionalString(source.data?.srcuser),
    targetUser:
      cleanOptionalString(source.data?.win?.eventdata?.targetUserName) ??
      cleanOptionalString(source.data?.dstuser),
    logonType: cleanOptionalString(source.data?.win?.eventdata?.logonType),
    processName:
      cleanOptionalString(source.data?.win?.eventdata?.processName) ??
      cleanOptionalString(source.data?.win?.eventdata?.image),
    sourceIp:
      cleanOptionalString(source.data?.win?.eventdata?.ipAddress) ??
      cleanOptionalString(source.data?.srcip),
    destinationIp: cleanOptionalString(source.data?.dstip),
    syscheckPath: cleanOptionalString(source.syscheck?.path),
    syscheckEvent: cleanOptionalString(source.syscheck?.event),
    complianceStandards: extractComplianceStandards(source.rule),
  };

  return {
    id: cleanOptionalString(source.id) ?? hit._id,
    documentId: cleanOptionalString(hit._id) ?? undefined,
    indexName: cleanOptionalString(hit._index) ?? undefined,
    timestamp,
    rawTimestamp,
    severity,
    ruleLevel,
    ruleId,
    description,
    agentName,
    agentId,
    agentIp,
    windowsEventId,
    mitre,
    metadata,
  };
}

export function buildRecentAlertsFromHits(
  hits: WazuhIndexerHit[],
): RecentAlertItem[] {
  return hits.slice(0, 10).map((hit) => {
    const source = hit._source ?? {};
    const parsedLevel = Number(source.rule?.level ?? 0);
    const ruleLevel =
      Number.isFinite(parsedLevel) && parsedLevel >= 0 ? parsedLevel : 0;
    const severity = classifyWazuhRuleLevel(ruleLevel);
    const description =
      source.rule?.description?.trim() || 'Wazuh security event';
    const agentName =
      source.agent?.name?.trim() ||
      source.agent?.id?.trim() ||
      'Unknown Agent';
    const agentId = source.agent?.id?.trim() || undefined;
    const rawTime = source.timestamp ?? source['@timestamp'];
    const eventId =
      source.rule?.id !== undefined && source.rule?.id !== null
        ? String(source.rule.id)
        : '—';

    return {
      id: source.id ? String(source.id) : hit._id,
      severity,
      ruleLevel,
      description,
      agent: agentName,
      agentId,
      timestamp: formatAlertTimestamp(rawTime),
      eventId,
    };
  });
}

export function buildEmptyAlertTrend(
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
  fillValue: number | null = null,
): AlertTrendPoint[] {
  const config = TIME_RANGE_CONFIG[timeRange];
  const startSlot = nowDate.getTime() - config.durationMs;

  const points: AlertTrendPoint[] = [];
  for (let i = 0; i < config.bucketCount; i++) {
    const slotMs = startSlot + i * config.stepMs;
    points.push({
      hour: formatBucketLabel(slotMs, timeRange),
      count: fillValue,
    });
  }
  return points;
}

export function buildAlertTrendFromBuckets(
  buckets: WazuhIndexerDateHistogramBucket[],
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): AlertTrendPoint[] {
  const config = TIME_RANGE_CONFIG[timeRange];

  if (buckets.length === 0) {
    return buildEmptyAlertTrend(timeRange, nowDate, 0);
  }

  const sorted = [...buckets].sort((a, b) => a.key - b.key);
  const endMs = nowDate.getTime();
  const startMs = endMs - config.durationMs;
  const expectedOffset =
    ((startMs % config.stepMs) + config.stepMs) % config.stepMs;
  const firstBucketOffset =
    ((sorted[0].key % config.stepMs) + config.stepMs) % config.stepMs;

  let gridStart: number;
  if (firstBucketOffset === expectedOffset) {
    gridStart = startMs;
  } else {
    const phaseShift = firstBucketOffset;
    const windowEndAligned =
      Math.floor((endMs - phaseShift) / config.stepMs) * config.stepMs +
      phaseShift;
    const windowStartAligned =
      windowEndAligned - (config.bucketCount - 1) * config.stepMs;
    const firstKey = sorted[0].key;
    const lastKey = sorted[sorted.length - 1].key;
    const isWithinNowWindow =
      firstKey >= windowStartAligned - config.stepMs &&
      lastKey <= windowEndAligned + config.stepMs;
    gridStart = isWithinNowWindow ? windowStartAligned : firstKey;
  }

  const slotTotals = new Array<number>(config.bucketCount).fill(0);
  for (const bucket of sorted) {
    const rawIdx = Math.floor((bucket.key - gridStart) / config.stepMs);
    const clampedIdx = Math.max(0, Math.min(config.bucketCount - 1, rawIdx));
    slotTotals[clampedIdx] += Number(bucket.doc_count ?? 0);
  }

  const points: AlertTrendPoint[] = [];
  for (let i = 0; i < config.bucketCount; i++) {
    const slotMs = gridStart + i * config.stepMs;
    points.push({
      hour: formatBucketLabel(slotMs, timeRange),
      count: slotTotals[i],
    });
  }

  return points;
}

function getHitTimestampMs(hit: WazuhIndexerHit): number | null {
  const raw =
    cleanOptionalString(hit._source?.timestamp) ??
    cleanOptionalString(hit._source?.['@timestamp']);
  return parseRawTimestampMs(raw);
}

export function filterMonitoredAlertHits(
  hits: readonly WazuhIndexerHit[],
): WazuhIndexerHit[] {
  return hits.filter((hit) => isMonitoredAgentId(hit._source?.agent?.id));
}

export function filterAlertHitsByTimeRange(
  hits: readonly WazuhIndexerHit[],
  range: TimeRangeOption,
  nowDate: Date = new Date(),
): WazuhIndexerHit[] {
  const { startMs, endMs } = computeTimeRangeBounds(range, nowDate);
  return hits.filter((hit) => {
    const ts = getHitTimestampMs(hit);
    return ts !== null && ts >= startMs && ts <= endMs;
  });
}

export function matchesAlertAgent(
  hit: WazuhIndexerHit,
  agentFilter: string,
): boolean {
  if (agentFilter === 'all') {
    return true;
  }
  const agentName = cleanOptionalString(hit._source?.agent?.name);
  const agentId = cleanOptionalString(hit._source?.agent?.id);
  return agentName === agentFilter || agentId === agentFilter;
}

export function matchesAlertSearch(
  hit: WazuhIndexerHit,
  search: string,
): boolean {
  if (!search) {
    return true;
  }
  const needle = search.toLowerCase();
  const description = (
    cleanOptionalString(hit._source?.rule?.description) ?? ''
  ).toLowerCase();
  const ruleId = (cleanOptionalString(hit._source?.rule?.id) ?? '').toLowerCase();
  return description.includes(needle) || ruleId.includes(needle);
}

export function matchesAlertSeverity(
  hit: WazuhIndexerHit,
  severityFilter: AlertSeverityFilter,
): boolean {
  if (severityFilter === 'all') {
    return true;
  }
  const rawLevel = Number(hit._source?.rule?.level ?? 0);
  const ruleLevel = Number.isFinite(rawLevel) && rawLevel >= 0 ? rawLevel : 0;
  return classifyWazuhRuleLevel(ruleLevel) === severityFilter;
}

export function sortAlertHitsByTimestamp(
  hits: readonly WazuhIndexerHit[],
  order: 'desc' | 'asc' = 'desc',
): WazuhIndexerHit[] {
  const factor = order === 'desc' ? -1 : 1;
  return [...hits].sort((a, b) => {
    const aMs = getHitTimestampMs(a) ?? 0;
    const bMs = getHitTimestampMs(b) ?? 0;
    if (aMs !== bMs) {
      return (aMs - bMs) * factor;
    }
    return a._id.localeCompare(b._id) * factor;
  });
}

export function buildAlertTrendFromHits(
  hits: readonly WazuhIndexerHit[],
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): AlertTrendPoint[] {
  const config = TIME_RANGE_CONFIG[timeRange];
  const { startMs, endMs } = computeTimeRangeBounds(timeRange, nowDate);
  const slotTotals = new Array<number>(config.bucketCount).fill(0);

  for (const hit of hits) {
    if (!isMonitoredAgentId(hit._source?.agent?.id)) {
      continue;
    }
    const ts = getHitTimestampMs(hit);
    if (ts === null || ts < startMs || ts > endMs) {
      continue;
    }
    const rawIdx = Math.floor((ts - startMs) / config.stepMs);
    const clampedIdx = Math.max(0, Math.min(config.bucketCount - 1, rawIdx));
    slotTotals[clampedIdx] += 1;
  }

  const points: AlertTrendPoint[] = [];
  for (let i = 0; i < config.bucketCount; i++) {
    const slotMs = startMs + i * config.stepMs;
    points.push({
      hour: formatBucketLabel(slotMs, timeRange),
      count: slotTotals[i],
    });
  }
  return points;
}

export function queryPaginatedAlertsFromHits(
  allHits: readonly WazuhIndexerHit[],
  rawParams: RawAlertsQueryParams = {},
  nowDate: Date = new Date(),
): {
  filters: AlertsFilterParams;
  severitySummary: SeveritySummary;
  availableAgents: string[];
  alerts: SecurityAlertRecord[];
  pagination: AlertsPaginationMeta;
  allMatchingRecords: SecurityAlertRecord[];
} {
  const filters = validateAlertsFilterParams(rawParams);
  const monitoredHits = filterMonitoredAlertHits(allHits);
  const timeWindowHits = filterAlertHitsByTimeRange(
    monitoredHits,
    filters.range,
    nowDate,
  );

  const agentSet = new Set<string>();
  for (const hit of timeWindowHits) {
    const name = cleanOptionalString(hit._source?.agent?.name);
    if (name) {
      agentSet.add(name);
    }
  }
  if (filters.agent !== 'all') {
    agentSet.add(filters.agent);
  }

  const baseFilteredHits = timeWindowHits.filter(
    (hit) =>
      matchesAlertAgent(hit, filters.agent) &&
      matchesAlertSearch(hit, filters.search),
  );

  const severitySummary = aggregateAlertsBySeverity(baseFilteredHits);

  const tableFilteredHits = sortAlertHitsByTimestamp(
    baseFilteredHits.filter((hit) =>
      matchesAlertSeverity(hit, filters.severity),
    ),
    'desc',
  );

  const totalItems = tableFilteredHits.length;
  const boundedTotalItems = Math.min(totalItems, MAX_OPENSEARCH_RESULT_WINDOW);
  const totalPages = Math.max(
    1,
    Math.ceil(boundedTotalItems / filters.pageSize),
  );
  const effectivePage = Math.min(filters.page, totalPages);
  const startIndex = (effectivePage - 1) * filters.pageSize;
  const pageHits = tableFilteredHits.slice(
    startIndex,
    startIndex + filters.pageSize,
  );

  return {
    filters: { ...filters, page: effectivePage },
    severitySummary,
    availableAgents: Array.from(agentSet).sort((a, b) => a.localeCompare(b)),
    alerts: pageHits.map(normalizeSecurityAlertHit),
    pagination: {
      page: effectivePage,
      pageSize: filters.pageSize,
      totalItems,
      totalPages,
      maxResultWindow: MAX_OPENSEARCH_RESULT_WINDOW,
      windowCapped: totalItems > MAX_OPENSEARCH_RESULT_WINDOW,
    },
    allMatchingRecords: tableFilteredHits
      .slice(0, MAX_CSV_EXPORT_RECORDS)
      .map(normalizeSecurityAlertHit),
  };
}

export function queryEndpointAlertsFromHits(
  allHits: readonly WazuhIndexerHit[],
  agentId: string,
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): {
  totalAlerts: number;
  severitySummary: SeveritySummary;
  recentAlerts: SecurityAlertRecord[];
} {
  const monitoredHits = filterMonitoredAlertHits(allHits);
  const scoped = sortAlertHitsByTimestamp(
    filterAlertHitsByTimeRange(monitoredHits, timeRange, nowDate).filter(
      (hit) => cleanOptionalString(hit._source?.agent?.id) === agentId,
    ),
    'desc',
  );

  return {
    totalAlerts: scoped.length,
    severitySummary:
      scoped.length > 0
        ? aggregateAlertsBySeverity(scoped)
        : createZeroSeveritySummary(),
    recentAlerts: scoped.slice(0, 10).map(normalizeSecurityAlertHit),
  };
}

export function aggregatePerAgentAlertsFromHits(
  allHits: readonly WazuhIndexerHit[],
  timeRange: TimeRangeOption,
  nowDate: Date = new Date(),
): {
  agentAlertCounts: Record<string, NetworkAgentAlertMetrics>;
  totalAlertsInRange: number;
} {
  const monitoredInWindow = filterAlertHitsByTimeRange(
    filterMonitoredAlertHits(allHits),
    timeRange,
    nowDate,
  );

  const grouped = new Map<string, WazuhIndexerHit[]>();
  for (const hit of monitoredInWindow) {
    const agentId = cleanOptionalString(hit._source?.agent?.id);
    if (!agentId) continue;
    const bucket = grouped.get(agentId);
    if (bucket) {
      bucket.push(hit);
    } else {
      grouped.set(agentId, [hit]);
    }
  }

  const agentAlertCounts: Record<string, NetworkAgentAlertMetrics> = {};
  for (const [agentId, agentHits] of grouped.entries()) {
    agentAlertCounts[agentId] = {
      total: agentHits.length,
      severity: aggregateAlertsBySeverity(agentHits),
    };
  }

  return {
    agentAlertCounts,
    totalAlertsInRange: monitoredInWindow.length,
  };
}

export function lookupEvidenceFromHits(
  allHits: readonly WazuhIndexerHit[],
  refs: readonly string[],
): {
  evidence: SecurityAlertRecord[];
  missingRefs: string[];
} {
  if (refs.length === 0) {
    return { evidence: [], missingRefs: [] };
  }

  const refSet = new Set(refs);
  const matched = sortAlertHitsByTimestamp(
    allHits.filter((hit) => {
      const sourceId = cleanOptionalString(hit._source?.id);
      return refSet.has(hit._id) || (sourceId !== null && refSet.has(sourceId));
    }),
    'asc',
  ).slice(0, MAX_EVIDENCE_REFS_PER_QUERY);

  const evidence = matched.map(normalizeSecurityAlertHit);
  const foundIds = new Set<string>();
  for (const record of evidence) {
    foundIds.add(record.id);
    if (record.documentId) {
      foundIds.add(record.documentId);
    }
  }

  const missingRefs = refs.filter((ref) => !foundIds.has(ref));
  return { evidence, missingRefs };
}

/**
 * Protects against CSV formula injection (OWASP CSV Injection) and escapes quotes.
 */
export function sanitizeCsvCell(
  rawValue: string | number | null | undefined,
): string {
  const stringValue =
    rawValue === null || rawValue === undefined ? '' : String(rawValue);
  const strippedControl = stringValue.replace(
    /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g,
    '',
  );
  const singleLine = strippedControl.replace(/[\r\n]+/g, ' ').trim();
  const safeFormula =
    CSV_FORMULA_PREFIX_REGEX.test(singleLine) ||
    CSV_FORMULA_PREFIX_REGEX.test(strippedControl)
      ? `'${singleLine}`
      : singleLine;
  const escapedQuotes = safeFormula.replace(/"/g, '""');
  return `"${escapedQuotes}"`;
}

/**
 * Builds a CSV string containing strictly the 5 visible table columns
 * for up to MAX_CSV_EXPORT_RECORDS (1,000) records.
 */
export function buildSafeAlertsCsv(records: SecurityAlertRecord[]): string {
  const headers = [
    'Timestamp',
    'Severity',
    'Event Description',
    'Rule ID',
    'Source Agent',
  ];
  const headerLine = headers.map((h) => `"${h}"`).join(',');

  const rows = records.slice(0, MAX_CSV_EXPORT_RECORDS).map((alert) => {
    const severityLabel = NEXUS_SEVERITY_RANGES[alert.severity].label;
    return [
      sanitizeCsvCell(alert.timestamp),
      sanitizeCsvCell(severityLabel),
      sanitizeCsvCell(alert.description),
      sanitizeCsvCell(alert.ruleId),
      sanitizeCsvCell(alert.agentName),
    ].join(',');
  });

  return [headerLine, ...rows].join('\r\n');
}

