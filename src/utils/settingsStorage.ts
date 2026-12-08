import type {
  MonitoringPreferences,
  RefreshIntervalSeconds,
  TimeRangeOption,
  TimestampFormatOption,
  TimezoneDisplayMode,
} from '../types/soc';
import type { StorageLike } from './investigationStorage';

export const SETTINGS_STORAGE_KEY = 'nexus_soc_settings_v1';
export const SETTINGS_SCHEMA_VERSION = 1;

export interface SettingsStorageEnvelopeV1 {
  schemaVersion: 1;
  updatedAt: string;
  preferences: MonitoringPreferences;
}

export const VALID_REFRESH_INTERVALS: readonly RefreshIntervalSeconds[] = [
  15, 30, 60, 300,
];

const VALID_TIME_RANGES = new Set<TimeRangeOption>(['24h', '7d', '30d']);
const VALID_TIMESTAMP_FORMATS = new Set<TimestampFormatOption>([
  'iso-24h',
  'locale-short',
  'iso-8601',
]);
const VALID_TIMEZONES = new Set<TimezoneDisplayMode>([
  'America/Sao_Paulo',
  'utc',
]);

export const DEFAULT_MONITORING_PREFERENCES: MonitoringPreferences = {
  autoRefreshEnabled: false,
  refreshIntervalSeconds: 30,
  defaultTimeRange: '24h',
  timestampFormat: 'locale-short',
  timezoneMode: 'America/Sao_Paulo',
};

function getDefaultStorage(): StorageLike | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  return null;
}

export function sanitizeMonitoringPreferences(
  raw: unknown,
): MonitoringPreferences {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_MONITORING_PREFERENCES };
  }

  const obj = raw as Record<string, unknown>;
  const autoRefreshEnabled =
    typeof obj.autoRefreshEnabled === 'boolean'
      ? obj.autoRefreshEnabled
      : DEFAULT_MONITORING_PREFERENCES.autoRefreshEnabled;

  const intervalNum = Number(obj.refreshIntervalSeconds);
  const refreshIntervalSeconds = VALID_REFRESH_INTERVALS.includes(
    intervalNum as RefreshIntervalSeconds,
  )
    ? (intervalNum as RefreshIntervalSeconds)
    : DEFAULT_MONITORING_PREFERENCES.refreshIntervalSeconds;

  const defaultTimeRange = VALID_TIME_RANGES.has(
    obj.defaultTimeRange as TimeRangeOption,
  )
    ? (obj.defaultTimeRange as TimeRangeOption)
    : DEFAULT_MONITORING_PREFERENCES.defaultTimeRange;

  const timestampFormat = VALID_TIMESTAMP_FORMATS.has(
    obj.timestampFormat as TimestampFormatOption,
  )
    ? (obj.timestampFormat as TimestampFormatOption)
    : DEFAULT_MONITORING_PREFERENCES.timestampFormat;

  const rawTz = obj.timezoneMode;
  const normalizedTz: TimezoneDisplayMode =
    rawTz === 'local' ? 'America/Sao_Paulo' : (rawTz as TimezoneDisplayMode);
  const timezoneMode = VALID_TIMEZONES.has(normalizedTz)
    ? normalizedTz
    : DEFAULT_MONITORING_PREFERENCES.timezoneMode;

  return {
    autoRefreshEnabled,
    refreshIntervalSeconds,
    defaultTimeRange,
    timestampFormat,
    timezoneMode,
  };
}

export function loadMonitoringPreferences(
  storage: StorageLike | null = getDefaultStorage(),
): MonitoringPreferences {
  if (!storage) {
    return { ...DEFAULT_MONITORING_PREFERENCES };
  }

  try {
    const raw = storage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) {
      return { ...DEFAULT_MONITORING_PREFERENCES };
    }

    const parsed = JSON.parse(raw) as Partial<SettingsStorageEnvelopeV1>;
    if (
      !parsed ||
      parsed.schemaVersion !== SETTINGS_SCHEMA_VERSION ||
      !parsed.preferences
    ) {
      return { ...DEFAULT_MONITORING_PREFERENCES };
    }

    return sanitizeMonitoringPreferences(parsed.preferences);
  } catch {
    return { ...DEFAULT_MONITORING_PREFERENCES };
  }
}

export function saveMonitoringPreferences(
  preferences: MonitoringPreferences,
  storage: StorageLike | null = getDefaultStorage(),
): MonitoringPreferences {
  const sanitized = sanitizeMonitoringPreferences(preferences);
  if (!storage) {
    return sanitized;
  }

  const envelope: SettingsStorageEnvelopeV1 = {
    schemaVersion: SETTINGS_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    preferences: sanitized,
  };

  storage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(envelope));
  return sanitized;
}

/**
 * Resets monitoring preferences to defaults without altering investigations
 * or any other local storage entries.
 */
export function restoreDefaultMonitoringPreferences(
  storage: StorageLike | null = getDefaultStorage(),
): MonitoringPreferences {
  return saveMonitoringPreferences(
    { ...DEFAULT_MONITORING_PREFERENCES },
    storage,
  );
}
