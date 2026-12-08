import type { StorageLike } from '../utils/investigationStorage.ts';
import {
  DEMO_DATASET_ID,
  DEMO_DATASET_SEED,
} from './seedDataset.ts';

export const DEMO_DATASET_STATE_STORAGE_KEY = 'nexus_soc_demo_state_v1';
export const DEMO_DATASET_STATE_SCHEMA_VERSION = 1;

export interface DemoDatasetStateEnvelopeV1 {
  schemaVersion: 1;
  datasetId: string;
  seed: number;
  referenceTimeIso: string;
  createdAt: string;
}

function getDefaultStorage(): StorageLike | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  return null;
}

function isValidIsoTimestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !value.trim()) {
    return false;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed);
}

/**
 * Loads a previously persisted demo dataset temporal anchor from localStorage,
 * validating schema version, dataset ID, seed, and ISO timestamp.
 * Returns null safely when absent or corrupted.
 */
export function loadPersistedDemoState(
  storage: StorageLike | null = getDefaultStorage(),
): DemoDatasetStateEnvelopeV1 | null {
  if (!storage) {
    return null;
  }

  try {
    const raw = storage.getItem(DEMO_DATASET_STATE_STORAGE_KEY);
    if (!raw) {
      return null;
    }

    const parsed = JSON.parse(raw) as Partial<DemoDatasetStateEnvelopeV1>;
    if (
      !parsed ||
      parsed.schemaVersion !== DEMO_DATASET_STATE_SCHEMA_VERSION ||
      parsed.datasetId !== DEMO_DATASET_ID ||
      parsed.seed !== DEMO_DATASET_SEED ||
      !isValidIsoTimestamp(parsed.referenceTimeIso)
    ) {
      return null;
    }

    return {
      schemaVersion: 1,
      datasetId: parsed.datasetId,
      seed: parsed.seed,
      referenceTimeIso: parsed.referenceTimeIso,
      createdAt: isValidIsoTimestamp(parsed.createdAt)
        ? parsed.createdAt
        : parsed.referenceTimeIso,
    };
  } catch {
    return null;
  }
}

/**
 * Persists the deterministic temporal anchor so page reloads never regenerate
 * alert IDs or shift timestamps of evidence linked to stored investigations.
 */
export function savePersistedDemoState(
  referenceTime: Date,
  storage: StorageLike | null = getDefaultStorage(),
): DemoDatasetStateEnvelopeV1 {
  const iso = referenceTime.toISOString();
  const envelope: DemoDatasetStateEnvelopeV1 = {
    schemaVersion: DEMO_DATASET_STATE_SCHEMA_VERSION,
    datasetId: DEMO_DATASET_ID,
    seed: DEMO_DATASET_SEED,
    referenceTimeIso: iso,
    createdAt: iso,
  };

  if (storage) {
    try {
      storage.setItem(DEMO_DATASET_STATE_STORAGE_KEY, JSON.stringify(envelope));
    } catch {
      // Ignore storage quota / private-mode write errors safely
    }
  }

  return envelope;
}

/**
 * Resolves a stable reference time across browser reloads.
 * - Reuses existing valid persisted anchor if present (preserving all alert IDs
 *   and investigation evidence timestamps).
 * - Creates and persists a new anchor safely when absent or corrupted.
 */
export function resolvePersistedDemoReferenceTime(
  storage: StorageLike | null = getDefaultStorage(),
  clock: () => Date = () => new Date(),
): Date {
  const existing = loadPersistedDemoState(storage);
  if (existing) {
    return new Date(existing.referenceTimeIso);
  }
  const fresh = clock();
  savePersistedDemoState(fresh, storage);
  return fresh;
}

