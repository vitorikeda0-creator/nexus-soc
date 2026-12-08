import type { MonitoringPreferences, TimezoneDisplayMode } from '../types/soc';
import { DEFAULT_MONITORING_PREFERENCES } from './settingsStorage.ts';

export const SAO_PAULO_TIMEZONE = 'America/Sao_Paulo' as const;

const ALREADY_FORMATTED_LOCAL_REGEX =
  /^(?:\d{2}\/\d{2}\/\d{4} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} BRT)$/;

export function getEffectiveIanaTimeZone(
  timezoneMode?: TimezoneDisplayMode | string,
): 'America/Sao_Paulo' | 'UTC' {
  return timezoneMode === 'utc' ? 'UTC' : SAO_PAULO_TIMEZONE;
}

export function getTimezoneShortLabel(
  timezoneMode?: TimezoneDisplayMode | string,
): 'UTC' | 'BRT' {
  return timezoneMode === 'utc' ? 'UTC' : 'BRT';
}

export function parseFlexibleTimestamp(raw?: string | null): Date | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '—' || /^invalid date$/i.test(trimmed)) {
    return null;
  }

  // Handle "YYYY-MM-DD HH:mm:ss UTC" produced by BFF formatting
  const utcSpaceMatch = trimmed.match(
    /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC$/,
  );
  if (utcSpaceMatch) {
    const parsedUtc = new Date(`${utcSpaceMatch[1]}T${utcSpaceMatch[2]}Z`);
    return Number.isNaN(parsedUtc.getTime()) ? null : parsedUtc;
  }

  // Do not re-parse already-formatted local display strings lacking an ISO offset
  if (ALREADY_FORMATTED_LOCAL_REGEX.test(trimmed)) {
    return null;
  }

  // Require full ISO-like structure so arbitrary strings cannot produce Invalid Date
  if (!/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2})/.test(trimmed)) {
    return null;
  }

  // Normalize "+0000" / "-0300" -> "+00:00" / "-03:00"
  const normalizedIso = trimmed.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const parsed = new Date(normalizedIso);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function extractTimeZoneDateParts(
  date: Date,
  ianaTimeZone: 'America/Sao_Paulo' | 'UTC',
): {
  year: string;
  month: string;
  day: string;
  hours: string;
  minutes: string;
  seconds: string;
} {
  const formatter = new Intl.DateTimeFormat('en-GB', {
    timeZone: ianaTimeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    hourCycle: 'h23',
  });

  const partMap: Record<string, string> = {};
  for (const part of formatter.formatToParts(date)) {
    if (part.type !== 'literal') {
      partMap[part.type] = part.value;
    }
  }

  return {
    year: partMap.year ?? String(date.getUTCFullYear()),
    month: partMap.month ?? '01',
    day: partMap.day ?? '01',
    hours: partMap.hour === '24' ? '00' : (partMap.hour ?? '00'),
    minutes: partMap.minute ?? '00',
    seconds: partMap.second ?? '00',
  };
}

function getIsoOffsetSuffix(
  date: Date,
  ianaTimeZone: 'America/Sao_Paulo' | 'UTC',
): string {
  if (ianaTimeZone === 'UTC') {
    return 'Z';
  }

  try {
    const offsetFormatter = new Intl.DateTimeFormat('en-US', {
      timeZone: ianaTimeZone,
      timeZoneName: 'longOffset',
    });
    const tzPart = offsetFormatter
      .formatToParts(date)
      .find((part) => part.type === 'timeZoneName')?.value;

    const longMatch = tzPart?.match(/GMT([+-]\d{2}:\d{2})/);
    if (longMatch) {
      return longMatch[1];
    }
    const shortMatch = tzPart?.match(/GMT([+-])(\d{1,2})/);
    if (shortMatch) {
      return `${shortMatch[1]}${shortMatch[2].padStart(2, '0')}:00`;
    }
    if (tzPart === 'GMT') {
      return 'Z';
    }
  } catch {
    // Fall back safely below if longOffset is unavailable in older runtimes
  }

  return '-03:00';
}

export function formatDisplayTimestamp(
  raw: string | null | undefined,
  prefs: Pick<
    MonitoringPreferences,
    'timestampFormat' | 'timezoneMode'
  > = DEFAULT_MONITORING_PREFERENCES,
): string {
  if (!raw || !raw.trim() || raw.trim() === '—') {
    return '—';
  }

  const trimmed = raw.trim();
  if (ALREADY_FORMATTED_LOCAL_REGEX.test(trimmed)) {
    return trimmed;
  }

  const parsed = parseFlexibleTimestamp(trimmed);
  if (!parsed) {
    return '—';
  }

  const ianaTimeZone = getEffectiveIanaTimeZone(prefs.timezoneMode);
  const { year, month, day, hours, minutes, seconds } =
    extractTimeZoneDateParts(parsed, ianaTimeZone);

  if (prefs.timestampFormat === 'iso-8601') {
    const tzSuffix = getIsoOffsetSuffix(parsed, ianaTimeZone);
    return `${year}-${month}-${day}T${hours}:${minutes}:${seconds}${tzSuffix}`;
  }

  if (prefs.timestampFormat === 'locale-short') {
    return `${day}/${month}/${year} ${hours}:${minutes}:${seconds}`;
  }

  // 'iso-24h'
  const tzLabel = getTimezoneShortLabel(prefs.timezoneMode);
  return `${year}-${month}-${day} ${hours}:${minutes}:${seconds} ${tzLabel}`;
}

/**
 * Formats an Alert Trend bucket label (e.g. "14h" from backend UTC slot)
 * using Intl.DateTimeFormat in the active display timezone.
 */
export function formatTrendBucketLabel(
  label: string,
  timezoneMode?: TimezoneDisplayMode,
): string {
  const hourMatch = label.trim().match(/^(\d{2})h$/);
  if (!hourMatch) {
    return label;
  }

  const ianaTimeZone = getEffectiveIanaTimeZone(timezoneMode);
  if (ianaTimeZone === 'UTC') {
    return `${hourMatch[1]}h`;
  }

  const utcHour = Number(hourMatch[1]);
  if (!Number.isFinite(utcHour) || utcHour < 0 || utcHour > 23) {
    return label;
  }

  const now = new Date();
  const sampleInstant = new Date(
    Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate(),
      utcHour,
      0,
      0,
    ),
  );
  const formattedHour = new Intl.DateTimeFormat('en-GB', {
    timeZone: ianaTimeZone,
    hour: '2-digit',
    hourCycle: 'h23',
  }).format(sampleInstant);

  return `${formattedHour.padStart(2, '0')}h`;
}
