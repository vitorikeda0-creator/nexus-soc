import type { WazuhAgentConnectionStatus } from '../types/soc.ts';
import { cleanOptionalString, parseRawTimestampMs } from './timeRange.ts';
import type {
  WazuhAgentRawItem,
  WazuhDatasetOrigin,
  WazuhDemoDataset,
  WazuhIndexerHit,
} from './wazuhTypes.ts';

const VALID_AGENT_STATUSES = new Set<WazuhAgentConnectionStatus>([
  'active',
  'disconnected',
  'pending',
  'never_connected',
]);

const VALID_DATASET_ORIGINS = new Set<WazuhDatasetOrigin>([
  'deterministic-demo',
  'anonymized-replay',
]);

export interface DatasetValidationResult {
  valid: boolean;
  errors: string[];
}

export function isValidWazuhAgentRawItem(
  value: unknown,
): value is WazuhAgentRawItem {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const item = value as Record<string, unknown>;
  const id = cleanOptionalString(item.id);
  const name = cleanOptionalString(item.name);
  const status = item.status as WazuhAgentConnectionStatus;
  return Boolean(id && name && VALID_AGENT_STATUSES.has(status));
}

export function isValidWazuhIndexerHit(
  value: unknown,
): value is WazuhIndexerHit {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const hit = value as Record<string, unknown>;
  const id = cleanOptionalString(hit._id);
  if (!id) {
    return false;
  }
  if (!hit._source || typeof hit._source !== 'object') {
    return false;
  }
  const source = hit._source as Record<string, unknown>;
  const rawTs =
    cleanOptionalString(source.timestamp) ??
    cleanOptionalString(source['@timestamp']);
  if (!rawTs || parseRawTimestampMs(rawTs) === null) {
    return false;
  }
  return true;
}

export function validateWazuhDemoDataset(
  value: unknown,
): DatasetValidationResult {
  const errors: string[] = [];

  if (!value || typeof value !== 'object') {
    return { valid: false, errors: ['Dataset must be a non-null object.'] };
  }

  const candidate = value as Partial<WazuhDemoDataset>;
  const meta = candidate.metadata;

  if (!meta || typeof meta !== 'object') {
    errors.push('Dataset is missing metadata block.');
  } else {
    if (meta.schemaVersion !== 1) {
      errors.push('Unsupported dataset schemaVersion (expected 1).');
    }
    if (!cleanOptionalString(meta.id)) {
      errors.push('Dataset metadata.id is required.');
    }
    if (!VALID_DATASET_ORIGINS.has(meta.origin)) {
      errors.push('Invalid dataset metadata.origin.');
    }
    if (!cleanOptionalString(meta.label)) {
      errors.push('Dataset metadata.label is required.');
    }
    if (
      typeof meta.windowDays !== 'number' ||
      !Number.isFinite(meta.windowDays) ||
      meta.windowDays <= 0
    ) {
      errors.push('Dataset metadata.windowDays must be a positive number.');
    }
  }

  if (!Array.isArray(candidate.agents)) {
    errors.push('Dataset agents must be an array.');
  } else {
    candidate.agents.forEach((agent, idx) => {
      if (!isValidWazuhAgentRawItem(agent)) {
        errors.push(`Invalid Wazuh agent entry at index ${idx}.`);
      }
    });
  }

  if (!Array.isArray(candidate.alerts)) {
    errors.push('Dataset alerts must be an array.');
  } else {
    candidate.alerts.forEach((hit, idx) => {
      if (!isValidWazuhIndexerHit(hit)) {
        errors.push(`Invalid Wazuh alert hit at index ${idx}.`);
      }
    });
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

