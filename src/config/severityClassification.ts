import type { SeverityLevel } from '../types/soc.ts';

export interface SeverityRangeSpec {
  key: SeverityLevel;
  label: string;
  minLevel: number;
  /** Inclusive upper bound, or null when open-ended (e.g. rule.level >= 12). */
  maxLevel: number | null;
  /** OpenSearch range aggregation `from` (inclusive) */
  openSearchFrom: number;
  /** OpenSearch range aggregation `to` (exclusive); omitted for open-ended upper range */
  openSearchTo?: number;
  ruleLevelLabel: string;
}

/**
 * Centralized NEXUS SOC Custom Severity Classification for Wazuh `rule.level`.
 *
 * Official NEXUS SOC mapping:
 * - Critical: rule.level >= 12 (includes 12–15 and custom levels >= 16)
 * - High:     rule.level 8–11
 * - Medium:   rule.level 5–7
 * - Low:      rule.level 0–4
 */
export const NEXUS_SEVERITY_RANGES: Record<SeverityLevel, SeverityRangeSpec> = {
  critical: {
    key: 'critical',
    label: 'Critical',
    minLevel: 12,
    maxLevel: null,
    openSearchFrom: 12,
    ruleLevelLabel: 'rule.level 12+',
  },
  high: {
    key: 'high',
    label: 'High',
    minLevel: 8,
    maxLevel: 11,
    openSearchFrom: 8,
    openSearchTo: 12,
    ruleLevelLabel: 'rule.level 8–11',
  },
  medium: {
    key: 'medium',
    label: 'Medium',
    minLevel: 5,
    maxLevel: 7,
    openSearchFrom: 5,
    openSearchTo: 8,
    ruleLevelLabel: 'rule.level 5–7',
  },
  low: {
    key: 'low',
    label: 'Low',
    minLevel: 0,
    maxLevel: 4,
    openSearchFrom: 0,
    openSearchTo: 5,
    ruleLevelLabel: 'rule.level 0–4',
  },
};

export function classifyWazuhRuleLevel(ruleLevel: number): SeverityLevel {
  if (!Number.isFinite(ruleLevel) || ruleLevel < 0) {
    return 'low';
  }
  if (ruleLevel >= NEXUS_SEVERITY_RANGES.critical.minLevel) {
    return 'critical';
  }
  if (ruleLevel >= NEXUS_SEVERITY_RANGES.high.minLevel) {
    return 'high';
  }
  if (ruleLevel >= NEXUS_SEVERITY_RANGES.medium.minLevel) {
    return 'medium';
  }
  return 'low';
}
