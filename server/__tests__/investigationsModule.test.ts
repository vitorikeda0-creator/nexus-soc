import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import type { SecurityAlertRecord } from '../../src/types/soc.ts';
import {
  buildInvestigationMarkdownReport,
  extractAffectedEndpoints,
  extractMitreSummary,
} from '../../src/utils/investigationMarkdown.ts';
import {
  INVESTIGATION_SCHEMA_VERSION,
  INVESTIGATION_STORAGE_KEY,
  type StorageLike,
  addAlertToInvestigationRecord,
  addAnalystNoteRecord,
  createInvestigationRecord,
  deleteInvestigationRecord,
  loadInvestigationsFromStorage,
  removeAlertFromInvestigationRecord,
  updateInvestigationRecord,
} from '../../src/utils/investigationStorage.ts';
import { createBffServer } from '../app.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import { getOverviewAlertsSnapshot } from '../services/alertOverviewService.ts';
import {
  exportFilteredAlertsCsv,
  getPaginatedAlertsSnapshot,
} from '../services/alertsModuleService.ts';
import {
  getEndpointAlertsSnapshot,
  getEndpointsModuleSnapshot,
} from '../services/endpointsModuleService.ts';
import {
  getInvestigationEvidenceSnapshot,
  parseEvidenceRefsParam,
} from '../services/investigationsModuleService.ts';
import { getNetworkLiveSnapshot } from '../services/networkModuleService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  DETAILED_AGENTS_LIST_FIXTURE,
  NETWORK_PER_AGENT_ALERTS_FIXTURE,
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE,
  THREE_ACTIVE_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

function createMemoryStorage(): StorageLike {
  const store = new Map<string, string>();
  return {
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

const SAMPLE_ALERT_RECORD: SecurityAlertRecord = {
  id: '1763460000.9001',
  documentId: 'doc-win-1',
  indexName: 'wazuh-alerts-4.x-2026.11.18',
  timestamp: '2026-11-18 11:39:00 UTC',
  rawTimestamp: '2026-11-18T11:39:00.646+0000',
  severity: 'high',
  ruleLevel: 9,
  ruleId: '60602',
  description: 'Windows application error event.',
  agentName: 'NEXUS-WIN02',
  agentId: '003',
  agentIp: '192.168.56.21',
  windowsEventId: '4107',
  mitre: {
    ids: ['T1078'],
    tactics: ['Initial Access', 'Persistence'],
    techniques: ['Valid Accounts'],
  },
  metadata: {
    decoderName: 'windows_eventchannel',
    location: 'EventChannel',
    managerName: 'wazuh-server',
    ruleGroups: ['windows', 'windows_application'],
    ruleFiredTimes: 31,
    windowsChannel: 'Application',
    windowsProvider: 'Microsoft-Windows-CAPI2',
    windowsComputer: 'NEXUS-WIN02.nexus.local',
    windowsSeverity: 'ERROR',
    subjectUser: 'SYSTEM',
    targetUser: 'Administrator',
    logonType: null,
    processName: null,
    sourceIp: null,
    destinationIp: null,
    syscheckPath: null,
    syscheckEvent: null,
    complianceStandards: ['PCI-DSS 10.2.4'],
  },
};

test('parseEvidenceRefsParam validates tokens and deduplicates references', () => {
  assert.deepEqual(parseEvidenceRefsParam(''), []);
  assert.deepEqual(
    parseEvidenceRefsParam('doc-win-1, 1763460000.9001, doc-win-1'),
    ['doc-win-1', '1763460000.9001'],
  );

  assert.throws(
    () => parseEvidenceRefsParam('doc-1,bad/ref?script'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'INVALID_RESPONSE',
  );
});

test('getInvestigationEvidenceSnapshot verifies live Indexer evidence and identifies missing refs', async () => {
  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts(queryBody) {
      const shouldClauses = (
        (queryBody.query as { bool?: { should?: unknown[] } })?.bool?.should ??
        []
      ) as Array<{ ids?: { values?: string[] } }>;
      const requested = new Set(shouldClauses[0]?.ids?.values ?? []);
      const matchingHits = (
        SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE.hits?.hits ?? []
      ).filter((h) => requested.has(h._id));

      return {
        ...SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE,
        hits: {
          total: { value: matchingHits.length, relation: 'eq' },
          hits: matchingHits,
        },
      };
    },
  };

  const snap = await getInvestigationEvidenceSnapshot(
    indexerClient,
    'doc-win-1,expired-doc-999',
  );

  assert.equal(snap.indexerConnection.connected, true);
  assert.equal(snap.evidence.length, 1);
  assert.equal(snap.evidence[0].documentId, 'doc-win-1');
  assert.deepEqual(snap.missingRefs, ['expired-doc-999']);

  // Indexer failure does not falsely mark refs as missing
  const failingIndexer: WazuhIndexerSearchClient = {
    async searchAlerts() {
      throw new WazuhClientError('AUTH_ERROR', 'Indexer credentials rejected');
    },
  };
  const failedSnap = await getInvestigationEvidenceSnapshot(
    failingIndexer,
    'doc-win-1',
  );
  assert.equal(failedSnap.indexerConnection.connected, false);
  assert.equal(failedSnap.indexerConnection.state, 'auth_error');
  assert.deepEqual(failedSnap.missingRefs, []);
  assert.deepEqual(failedSnap.evidence, []);
});

test('versioned local investigation storage supports CRUD, alert linking, notes, and safe parsing', () => {
  const storage = createMemoryStorage();

  // Corrupted storage gracefully returns empty array
  storage.setItem(INVESTIGATION_STORAGE_KEY, '{bad-json');
  assert.deepEqual(loadInvestigationsFromStorage(storage), []);

  // Create investigation with linked alert
  const { created, investigations } = createInvestigationRecord(
    {
      title: 'CAPI2 certificate error triage',
      description: 'Investigating repeated event 4107 on NEXUS-WIN02',
      priority: 'high',
      initialAlerts: [SAMPLE_ALERT_RECORD],
      initialNote: 'Confirmed lab workstation certificate renewal context.',
    },
    storage,
    new Date('2026-11-18T12:00:00.000Z'),
  );

  assert.match(created.id, /^INV-20261118-[0-9A-F]{6}$/);
  assert.equal(investigations.length, 1);
  assert.equal(created.status, 'open');
  assert.equal(created.alertRefs.length, 1);
  assert.equal(created.analystNotes.length, 1);

  // Verify stored envelope schema version and absence of raw logs/secrets
  const rawStored = JSON.parse(
    storage.getItem(INVESTIGATION_STORAGE_KEY) ?? '{}',
  ) as { schemaVersion: number; investigations: unknown[] };
  assert.equal(rawStored.schemaVersion, INVESTIGATION_SCHEMA_VERSION);
  const serialized = JSON.stringify(rawStored);
  assert.equal(serialized.includes('windowsComputer'), false);
  assert.equal(serialized.includes('complianceStandards'), false);

  // Deduplicates identical alert linking
  const dupAttempt = addAlertToInvestigationRecord(
    created.id,
    SAMPLE_ALERT_RECORD,
    storage,
  );
  assert.equal(dupAttempt.added, false);

  // Status, priority, conclusion, and note updates
  const afterUpdate = updateInvestigationRecord(
    created.id,
    {
      status: 'resolved',
      priority: 'low',
      conclusion: 'Benign Windows CAPI2 root update failure in offline lab.',
    },
    storage,
  );
  assert.equal(afterUpdate[0].status, 'resolved');
  assert.equal(afterUpdate[0].priority, 'low');
  assert.match(afterUpdate[0].conclusion, /Benign Windows CAPI2/);

  const afterNote = addAnalystNoteRecord(
    created.id,
    'Verified no malicious process activity.',
    storage,
  );
  assert.equal(afterNote[0].analystNotes.length, 2);

  const afterUnlink = removeAlertFromInvestigationRecord(
    created.id,
    'doc-win-1',
    storage,
  );
  assert.equal(afterUnlink[0].alertRefs.length, 0);

  const afterDelete = deleteInvestigationRecord(created.id, storage);
  assert.equal(afterDelete.length, 0);
});

test('buildInvestigationMarkdownReport exports approved fields and flags unavailable evidence', () => {
  const storage = createMemoryStorage();
  const { created } = createInvestigationRecord(
    {
      title: 'Triage NEXUS-WIN02 event 4107',
      description: 'Reviewing CAPI2 event burst',
      priority: 'high',
      initialAlerts: [SAMPLE_ALERT_RECORD],
      manualEndpoints: ['NEXUS-WS01'],
      initialNote: 'Observed by analyst in morning check.',
    },
    storage,
  );

  const endpoints = extractAffectedEndpoints(created, [SAMPLE_ALERT_RECORD]);
  assert.deepEqual(endpoints.fromAlerts, ['NEXUS-WIN02']);
  assert.deepEqual(endpoints.manualOnly, ['NEXUS-WS01']);

  const mitre = extractMitreSummary([SAMPLE_ALERT_RECORD]);
  assert.deepEqual(mitre.tactics, ['Initial Access', 'Persistence']);
  assert.deepEqual(mitre.techniques, [{ id: 'T1078', name: 'Valid Accounts' }]);

  const markdown = buildInvestigationMarkdownReport(
    created,
    [],
    ['doc-win-1'],
  );
  assert.match(markdown, /# NEXUS SOC Investigation Report/);
  assert.match(markdown, /not synchronized across computers/i);
  assert.match(markdown, /Unavailable in Indexer/);
  assert.match(markdown, /Observed by analyst in morning check\./);
  assert.equal(markdown.includes('NEXUS-WIN02.nexus.local'), false);
});

test('BFF exposes read-only /api/investigations/evidence endpoint', async () => {
  const managerClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return DETAILED_AGENTS_LIST_FIXTURE;
    },
    async getAgentsDetailed() {
      return DETAILED_AGENTS_LIST_FIXTURE;
    },
  };

  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts(queryBody) {
      const aggs = queryBody.aggs as Record<string, unknown> | undefined;
      if (aggs && 'by_agent' in aggs) {
        return NETWORK_PER_AGENT_ALERTS_FIXTURE;
      }
      if (!aggs) {
        return SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE;
      }
      return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const server = createBffServer(
    () => getOverviewAgentsSnapshot(managerClient),
    (range) => getOverviewAlertsSnapshot(indexerClient, range),
    (params) => getPaginatedAlertsSnapshot(indexerClient, params),
    (params) => exportFilteredAlertsCsv(indexerClient, params),
    () => getEndpointsModuleSnapshot(managerClient),
    (agentId, range) =>
      getEndpointAlertsSnapshot(indexerClient, agentId, range),
    (range) => getNetworkLiveSnapshot(managerClient, indexerClient, range),
    (rawRefs) => getInvestigationEvidenceSnapshot(indexerClient, rawRefs),
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const res = await fetch(
      `${baseUrl}/api/investigations/evidence?refs=doc-win-1,missing-ref-2`,
    );
    assert.equal(res.status, 200);
    const payload = (await res.json()) as {
      indexerConnection: { connected: boolean };
      evidence: SecurityAlertRecord[];
      missingRefs: string[];
    };
    assert.equal(payload.indexerConnection.connected, true);
    assert.equal(payload.evidence.length, 2);
    assert.deepEqual(payload.missingRefs, ['missing-ref-2']);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
