import type {
  InvestigationAlertRef,
  InvestigationAnalystNote,
  InvestigationPriority,
  InvestigationRecord,
  InvestigationStatus,
  SecurityAlertRecord,
} from '../types/soc';

export const INVESTIGATION_STORAGE_KEY = 'nexus_soc_investigations_v1';
export const DEMO_INVESTIGATION_STORAGE_KEY =
  'nexus_soc_demo_investigations_v1';
export const INVESTIGATION_SCHEMA_VERSION = 1;

export function getInvestigationStorageKey(
  mode: 'live' | 'demo' = 'live',
): string {
  return mode === 'demo'
    ? DEMO_INVESTIGATION_STORAGE_KEY
    : INVESTIGATION_STORAGE_KEY;
}

export interface InvestigationStorageEnvelopeV1 {
  schemaVersion: 1;
  updatedAt: string;
  investigations: InvestigationRecord[];
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const VALID_PRIORITIES = new Set<InvestigationPriority>([
  'critical',
  'high',
  'medium',
  'low',
]);

const VALID_STATUSES = new Set<InvestigationStatus>([
  'open',
  'investigating',
  'resolved',
]);

function getDefaultStorage(): StorageLike | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  return null;
}

function generateShortRandomHex(length: number): string {
  if (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.getRandomValues === 'function'
  ) {
    const bytes = new Uint8Array(Math.ceil(length / 2));
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
      .join('')
      .slice(0, length)
      .toUpperCase();
  }
  return Math.random().toString(16).slice(2, 2 + length).toUpperCase();
}

export function generateInvestigationId(now: Date = new Date()): string {
  const y = now.getUTCFullYear();
  const m = String(now.getUTCMonth() + 1).padStart(2, '0');
  const d = String(now.getUTCDate()).padStart(2, '0');
  return `INV-${y}${m}${d}-${generateShortRandomHex(6)}`;
}

/**
 * Converts a normalized alert into a minimal stable reference object.
 * Raw event payloads, credentials, and tokens are never stored.
 */
export function toInvestigationAlertRef(
  alert: SecurityAlertRecord,
  nowIso: string = new Date().toISOString(),
): InvestigationAlertRef {
  return {
    refKey: alert.documentId ?? alert.id,
    alertId: alert.id,
    documentId: alert.documentId ?? null,
    indexName: alert.indexName ?? null,
    timestamp: alert.timestamp,
    rawTimestamp: alert.rawTimestamp,
    severity: VALID_PRIORITIES.has(alert.severity) ? alert.severity : 'low',
    ruleLevel: Number.isFinite(alert.ruleLevel) ? alert.ruleLevel : 0,
    ruleId: String(alert.ruleId || '—'),
    description: String(alert.description || 'Wazuh security event'),
    agentName: String(alert.agentName || 'Unknown Agent'),
    agentId: alert.agentId ?? null,
    addedAt: nowIso,
  };
}

function sanitizeAlertRef(raw: unknown): InvestigationAlertRef | null {
  if (!raw || typeof raw !== 'object') return null;
  const item = raw as Record<string, unknown>;
  const alertId = typeof item.alertId === 'string' ? item.alertId.trim() : '';
  const documentId =
    typeof item.documentId === 'string' && item.documentId.trim()
      ? item.documentId.trim()
      : null;
  const refKey =
    typeof item.refKey === 'string' && item.refKey.trim()
      ? item.refKey.trim()
      : documentId ?? alertId;

  if (!refKey && !alertId) return null;

  const severity = VALID_PRIORITIES.has(item.severity as InvestigationPriority)
    ? (item.severity as InvestigationPriority)
    : 'low';

  return {
    refKey,
    alertId: alertId || refKey,
    documentId,
    indexName:
      typeof item.indexName === 'string' && item.indexName.trim()
        ? item.indexName.trim()
        : null,
    timestamp: typeof item.timestamp === 'string' ? item.timestamp : '—',
    rawTimestamp:
      typeof item.rawTimestamp === 'string' ? item.rawTimestamp : null,
    severity,
    ruleLevel:
      typeof item.ruleLevel === 'number' && Number.isFinite(item.ruleLevel)
        ? item.ruleLevel
        : 0,
    ruleId: typeof item.ruleId === 'string' ? item.ruleId : '—',
    description:
      typeof item.description === 'string'
        ? item.description
        : 'Wazuh security event',
    agentName:
      typeof item.agentName === 'string' ? item.agentName : 'Unknown Agent',
    agentId: typeof item.agentId === 'string' ? item.agentId : null,
    addedAt:
      typeof item.addedAt === 'string'
        ? item.addedAt
        : new Date().toISOString(),
  };
}

function sanitizeAnalystNote(raw: unknown): InvestigationAnalystNote | null {
  if (!raw || typeof raw !== 'object') return null;
  const item = raw as Record<string, unknown>;
  const content =
    typeof item.content === 'string' ? item.content.trim() : '';
  if (!content) return null;

  return {
    id:
      typeof item.id === 'string' && item.id.trim()
        ? item.id.trim()
        : `OBS-${generateShortRandomHex(6)}`,
    createdAt:
      typeof item.createdAt === 'string'
        ? item.createdAt
        : new Date().toISOString(),
    content,
  };
}

function sanitizeInvestigationRecord(raw: unknown): InvestigationRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const item = raw as Record<string, unknown>;
  const id = typeof item.id === 'string' ? item.id.trim() : '';
  const title = typeof item.title === 'string' ? item.title.trim() : '';
  if (!id || !title) return null;

  const priority = VALID_PRIORITIES.has(item.priority as InvestigationPriority)
    ? (item.priority as InvestigationPriority)
    : 'medium';
  const status = VALID_STATUSES.has(item.status as InvestigationStatus)
    ? (item.status as InvestigationStatus)
    : 'open';

  const alertRefs = Array.isArray(item.alertRefs)
    ? item.alertRefs
        .map(sanitizeAlertRef)
        .filter((ref): ref is InvestigationAlertRef => ref !== null)
    : [];

  const manualEndpoints = Array.isArray(item.manualEndpoints)
    ? Array.from(
        new Set(
          item.manualEndpoints
            .map((ep) => (typeof ep === 'string' ? ep.trim() : ''))
            .filter(Boolean),
        ),
      )
    : [];

  const analystNotes = Array.isArray(item.analystNotes)
    ? item.analystNotes
        .map(sanitizeAnalystNote)
        .filter((n): n is InvestigationAnalystNote => n !== null)
    : [];

  const nowIso = new Date().toISOString();

  return {
    id,
    title,
    description:
      typeof item.description === 'string' ? item.description.trim() : '',
    priority,
    status,
    createdAt: typeof item.createdAt === 'string' ? item.createdAt : nowIso,
    updatedAt: typeof item.updatedAt === 'string' ? item.updatedAt : nowIso,
    alertRefs,
    manualEndpoints,
    analystNotes,
    conclusion: typeof item.conclusion === 'string' ? item.conclusion : '',
  };
}

function sortByUpdatedDesc(
  records: InvestigationRecord[],
): InvestigationRecord[] {
  return [...records].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function loadInvestigationsFromStorage(
  storage: StorageLike | null = getDefaultStorage(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  if (!storage) return [];

  try {
    const raw = storage.getItem(storageKey);
    if (!raw) return [];

    const parsed = JSON.parse(raw) as Partial<InvestigationStorageEnvelopeV1>;
    if (
      !parsed ||
      parsed.schemaVersion !== INVESTIGATION_SCHEMA_VERSION ||
      !Array.isArray(parsed.investigations)
    ) {
      return [];
    }

    const sanitized = parsed.investigations
      .map(sanitizeInvestigationRecord)
      .filter((item): item is InvestigationRecord => item !== null);

    return sortByUpdatedDesc(sanitized);
  } catch {
    return [];
  }
}

export function saveInvestigationsToStorage(
  investigations: InvestigationRecord[],
  storage: StorageLike | null = getDefaultStorage(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const sorted = sortByUpdatedDesc(investigations);
  if (!storage) return sorted;

  const envelope: InvestigationStorageEnvelopeV1 = {
    schemaVersion: INVESTIGATION_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    investigations: sorted,
  };

  storage.setItem(storageKey, JSON.stringify(envelope));
  return sorted;
}

export interface CreateInvestigationInput {
  title: string;
  description: string;
  priority: InvestigationPriority;
  initialAlerts?: SecurityAlertRecord[];
  manualEndpoints?: string[];
  initialNote?: string;
}

export function createInvestigationRecord(
  input: CreateInvestigationInput,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): {
  created: InvestigationRecord;
  investigations: InvestigationRecord[];
} {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();

  const alertRefs: InvestigationAlertRef[] = [];
  const seenKeys = new Set<string>();
  for (const alert of input.initialAlerts ?? []) {
    const ref = toInvestigationAlertRef(alert, nowIso);
    if (!seenKeys.has(ref.refKey)) {
      seenKeys.add(ref.refKey);
      alertRefs.push(ref);
    }
  }

  const manualEndpoints = Array.from(
    new Set(
      (input.manualEndpoints ?? []).map((e) => e.trim()).filter(Boolean),
    ),
  );

  const analystNotes: InvestigationAnalystNote[] = [];
  if (input.initialNote && input.initialNote.trim()) {
    analystNotes.push({
      id: `OBS-${generateShortRandomHex(6)}`,
      createdAt: nowIso,
      content: input.initialNote.trim(),
    });
  }

  const created: InvestigationRecord = {
    id: generateInvestigationId(now),
    title: input.title.trim(),
    description: input.description.trim(),
    priority: VALID_PRIORITIES.has(input.priority) ? input.priority : 'medium',
    status: 'open',
    createdAt: nowIso,
    updatedAt: nowIso,
    alertRefs,
    manualEndpoints,
    analystNotes,
    conclusion: '',
  };

  const investigations = saveInvestigationsToStorage(
    [created, ...existing],
    storage,
    storageKey,
  );

  return { created, investigations };
}

export function updateInvestigationRecord(
  id: string,
  patch: Partial<
    Pick<
      InvestigationRecord,
      'title' | 'description' | 'priority' | 'status' | 'manualEndpoints' | 'conclusion'
    >
  >,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();

  const updated = existing.map((inv) => {
    if (inv.id !== id) return inv;
    return {
      ...inv,
      title:
        patch.title !== undefined && patch.title.trim()
          ? patch.title.trim()
          : inv.title,
      description:
        patch.description !== undefined
          ? patch.description.trim()
          : inv.description,
      priority:
        patch.priority !== undefined && VALID_PRIORITIES.has(patch.priority)
          ? patch.priority
          : inv.priority,
      status:
        patch.status !== undefined && VALID_STATUSES.has(patch.status)
          ? patch.status
          : inv.status,
      manualEndpoints:
        patch.manualEndpoints !== undefined
          ? Array.from(
              new Set(patch.manualEndpoints.map((e) => e.trim()).filter(Boolean)),
            )
          : inv.manualEndpoints,
      conclusion:
        patch.conclusion !== undefined ? patch.conclusion : inv.conclusion,
      updatedAt: nowIso,
    };
  });

  return saveInvestigationsToStorage(updated, storage, storageKey);
}

export function addAlertToInvestigationRecord(
  investigationId: string,
  alert: SecurityAlertRecord,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): {
  added: boolean;
  investigations: InvestigationRecord[];
} {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();
  const newRef = toInvestigationAlertRef(alert, nowIso);
  let added = false;

  const updated = existing.map((inv) => {
    if (inv.id !== investigationId) return inv;

    const alreadyLinked = inv.alertRefs.some(
      (ref) =>
        ref.refKey === newRef.refKey ||
        (newRef.documentId && ref.documentId === newRef.documentId) ||
        ref.alertId === newRef.alertId,
    );
    if (alreadyLinked) {
      return inv;
    }

    added = true;
    return {
      ...inv,
      alertRefs: [...inv.alertRefs, newRef],
      updatedAt: nowIso,
    };
  });

  const saved = saveInvestigationsToStorage(updated, storage, storageKey);
  return { added, investigations: saved };
}

export function removeAlertFromInvestigationRecord(
  investigationId: string,
  refKey: string,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();

  const updated = existing.map((inv) => {
    if (inv.id !== investigationId) return inv;
    return {
      ...inv,
      alertRefs: inv.alertRefs.filter((ref) => ref.refKey !== refKey),
      updatedAt: nowIso,
    };
  });

  return saveInvestigationsToStorage(updated, storage, storageKey);
}

export function addAnalystNoteRecord(
  investigationId: string,
  content: string,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const trimmed = content.trim();
  if (!trimmed) return loadInvestigationsFromStorage(storage, storageKey);

  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();

  const updated = existing.map((inv) => {
    if (inv.id !== investigationId) return inv;
    const note: InvestigationAnalystNote = {
      id: `OBS-${generateShortRandomHex(6)}`,
      createdAt: nowIso,
      content: trimmed,
    };
    return {
      ...inv,
      analystNotes: [...inv.analystNotes, note],
      updatedAt: nowIso,
    };
  });

  return saveInvestigationsToStorage(updated, storage, storageKey);
}

export function removeAnalystNoteRecord(
  investigationId: string,
  noteId: string,
  storage: StorageLike | null = getDefaultStorage(),
  now: Date = new Date(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  const nowIso = now.toISOString();

  const updated = existing.map((inv) => {
    if (inv.id !== investigationId) return inv;
    return {
      ...inv,
      analystNotes: inv.analystNotes.filter((note) => note.id !== noteId),
      updatedAt: nowIso,
    };
  });

  return saveInvestigationsToStorage(updated, storage, storageKey);
}

export function deleteInvestigationRecord(
  investigationId: string,
  storage: StorageLike | null = getDefaultStorage(),
  storageKey: string = INVESTIGATION_STORAGE_KEY,
): InvestigationRecord[] {
  const existing = loadInvestigationsFromStorage(storage, storageKey);
  return saveInvestigationsToStorage(
    existing.filter((inv) => inv.id !== investigationId),
    storage,
    storageKey,
  );
}
