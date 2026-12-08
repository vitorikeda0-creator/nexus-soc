import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEMO_DATASET_ID,
  DEMO_DATASET_SEED,
  DEMO_DATASET_STATE_STORAGE_KEY,
  DEMO_INVESTIGATION_IDS,
  DEMO_RULE_CATALOG,
  DEMO_SCENARIO_ALERT_IDS,
  buildDemoInvestigations,
  generateDemoDataset,
  getSessionDemoDataset,
  initializeDemoInvestigationsStorage,
  loadPersistedDemoState,
  resetDemoInvestigationsStorage,
  resetSessionDemoDatasetForTesting,
  resolvePersistedDemoReferenceTime,
} from '../../src/demo/index.ts';
import { parseRawTimestampMs } from '../../src/domain/index.ts';
import { DemoSocProvider } from '../../src/services/providers/demoSocProvider.ts';
import { LiveBffSocProvider } from '../../src/services/providers/liveBffProvider.ts';
import {
  DEFAULT_SOC_DATA_PROVIDER_MODE,
  createSocDataProvider,
  resolveSocDataProviderMode,
} from '../../src/services/providers/providerSelector.ts';
import { buildInvestigationMarkdownReport } from '../../src/utils/investigationMarkdown.ts';
import {
  DEMO_INVESTIGATION_STORAGE_KEY,
  INVESTIGATION_STORAGE_KEY,
  addAnalystNoteRecord,
  createInvestigationRecord,
  getInvestigationStorageKey,
  loadInvestigationsFromStorage,
  type StorageLike,
} from '../../src/utils/investigationStorage.ts';

function createMemoryStorage(): StorageLike & { store: Map<string, string> } {
  const store = new Map<string, string>();
  return {
    store,
    getItem(key: string) {
      return store.has(key) ? (store.get(key) ?? null) : null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

test('Stage 4: provider selection defaults to demo, preserves explicit live mode, and forbids silent fallback', async () => {
  assert.equal(DEFAULT_SOC_DATA_PROVIDER_MODE, 'demo');
  assert.equal(resolveSocDataProviderMode(undefined), 'demo');
  assert.equal(resolveSocDataProviderMode('demo'), 'demo');
  assert.equal(resolveSocDataProviderMode('live'), 'live');
  assert.throws(() => resolveSocDataProviderMode('hybrid'), /Invalid VITE_SOC_DATA_MODE/);

  const defaultProvider = createSocDataProvider({ env: {} });
  assert.equal(defaultProvider.mode, 'demo');

  // Explicit live provider must fail transparently without falling back to demo data
  const liveProvider = new LiveBffSocProvider({
    fetchImpl: async () => {
      throw new TypeError('connect ECONNREFUSED 127.0.0.1:3001');
    },
  });
  const overview = await liveProvider.fetchSocOverview('24h');
  assert.equal(overview.connection.connected, false);
  assert.equal(overview.connection.state, 'bff_unreachable');
  assert.equal(overview.totalAlerts, null);
  assert.equal(overview.recentAlerts.length, 0);
});

test('Stage 4: persisted temporal anchor keeps alert IDs, timestamps, and linked evidence stable across page reloads', async () => {
  const storage = createMemoryStorage();
  const t0 = new Date('2026-12-01T10:30:00.000Z');
  const tLater = new Date('2026-12-03T18:45:00.000Z');

  resetSessionDemoDatasetForTesting();
  const providerVisit1 = new DemoSocProvider({
    storage,
    now: () => t0,
  });

  const alertsVisit1 = await providerVisit1.fetchPaginatedAlerts({
    range: '30d',
    severity: 'all',
    agent: 'all',
    search: '',
    page: 1,
    pageSize: 50,
  });
  const persistedState = loadPersistedDemoState(storage);
  assert.ok(persistedState !== null);
  assert.equal(persistedState.datasetId, DEMO_DATASET_ID);
  assert.equal(persistedState.seed, DEMO_DATASET_SEED);
  assert.equal(persistedState.referenceTimeIso, t0.toISOString());

  // Seed investigations during visit 1
  const datasetVisit1 = providerVisit1.getDataset();
  assert.ok(datasetVisit1 !== null);
  const seededCases = initializeDemoInvestigationsStorage(datasetVisit1, storage);
  assert.equal(seededCases.length, 2);

  // Simulate full browser reload 2 days later (clear in-memory cache, keep localStorage)
  resetSessionDemoDatasetForTesting();
  const providerVisit2 = new DemoSocProvider({
    storage,
    now: () => tLater,
  });

  const alertsVisit2 = await providerVisit2.fetchPaginatedAlerts({
    range: '30d',
    severity: 'all',
    agent: 'all',
    search: '',
    page: 1,
    pageSize: 50,
  });

  // Alert IDs, timestamps, and total counts remain 100% identical across reload
  assert.equal(alertsVisit2.pagination.totalItems, alertsVisit1.pagination.totalItems);
  assert.deepEqual(
    alertsVisit2.alerts.map((a) => `${a.documentId}:${a.id}:${a.timestamp}`),
    alertsVisit1.alerts.map((a) => `${a.documentId}:${a.id}:${a.timestamp}`),
  );

  // All linked evidence refs from visit 1 still resolve cleanly on visit 2
  const persistedCases = loadInvestigationsFromStorage(
    storage,
    DEMO_INVESTIGATION_STORAGE_KEY,
  );
  for (const inv of persistedCases) {
    const refs = inv.alertRefs.map((r) => r.documentId ?? r.alertId);
    const ev = await providerVisit2.fetchInvestigationEvidence(refs);
    assert.equal(ev.evidence.length, refs.length);
    assert.deepEqual(ev.missingRefs, []);
  }

  // Corrupt storage value recovers safely without throwing
  storage.setItem(DEMO_DATASET_STATE_STORAGE_KEY, '{corrupted-json');
  const recoveredRef = resolvePersistedDemoReferenceTime(storage, () => tLater);
  assert.equal(recoveredRef.toISOString(), tLater.toISOString());
  const repaired = loadPersistedDemoState(storage);
  assert.equal(repaired?.referenceTimeIso, tLater.toISOString());

  resetSessionDemoDatasetForTesting();
});

test('Stage 4: demo investigations preserve visitor edits across reloads, support restore, and stay isolated from live storage', () => {
  const storage = createMemoryStorage();
  const ref = new Date('2026-11-18T15:00:00.000Z');
  const dataset = generateDemoDataset({ referenceTime: ref });

  assert.equal(getInvestigationStorageKey('demo'), DEMO_INVESTIGATION_STORAGE_KEY);
  assert.equal(getInvestigationStorageKey('live'), INVESTIGATION_STORAGE_KEY);

  // Create a live-mode case first
  createInvestigationRecord(
    {
      title: 'Live Production Triage',
      description: 'Stored strictly in live storage key.',
      priority: 'high',
    },
    storage,
    ref,
    INVESTIGATION_STORAGE_KEY,
  );

  // Initialize demo cases
  const initialDemo = initializeDemoInvestigationsStorage(dataset, storage);
  assert.deepEqual(
    initialDemo.map((c) => c.id),
    [DEMO_INVESTIGATION_IDS.case01, DEMO_INVESTIGATION_IDS.case02],
  );

  // Visitor adds an analyst note and creates a custom demo investigation
  addAnalystNoteRecord(
    DEMO_INVESTIGATION_IDS.case01,
    'Visitor triage note in Demo Mode.',
    storage,
    ref,
    DEMO_INVESTIGATION_STORAGE_KEY,
  );
  createInvestigationRecord(
    {
      title: 'Visitor Custom Demo Case',
      description: 'Created during interactive demo exploration.',
      priority: 'medium',
    },
    storage,
    ref,
    DEMO_INVESTIGATION_STORAGE_KEY,
  );

  // Re-initializing (simulating reload) MUST NOT overwrite visitor edits
  const afterReload = initializeDemoInvestigationsStorage(dataset, storage);
  assert.equal(afterReload.length, 3);
  const reloadedCase01 = afterReload.find((c) => c.id === DEMO_INVESTIGATION_IDS.case01);
  assert.ok(
    reloadedCase01?.analystNotes.some((n) =>
      n.content.includes('Visitor triage note in Demo Mode.'),
    ),
  );

  // Explicit Restore Demo Cases resets demo storage to the 2 seed cases
  const restored = resetDemoInvestigationsStorage(dataset, storage);
  assert.equal(restored.length, 2);
  assert.deepEqual(
    restored.map((c) => c.id),
    [DEMO_INVESTIGATION_IDS.case01, DEMO_INVESTIGATION_IDS.case02],
  );

  // Live storage remains completely untouched
  const liveCases = loadInvestigationsFromStorage(storage, INVESTIGATION_STORAGE_KEY);
  assert.equal(liveCases.length, 1);
  assert.equal(liveCases[0].title, 'Live Production Triage');
});

test('Stage 4: Wazuh v4.14.10 rule catalog corrections (60109, 60204 correlation window, 502, 503)', () => {
  // Rule 60109: level 8, MITRE T1098 (Account Manipulation / Persistence)
  assert.equal(DEMO_RULE_CATALOG.userAccountCreated.ruleId, '60109');
  assert.equal(DEMO_RULE_CATALOG.userAccountCreated.level, 8);
  assert.deepEqual(DEMO_RULE_CATALOG.userAccountCreated.mitre?.id, ['T1098']);
  assert.deepEqual(DEMO_RULE_CATALOG.userAccountCreated.mitre?.tactic, ['Persistence']);
  assert.deepEqual(DEMO_RULE_CATALOG.userAccountCreated.mitre?.technique, [
    'Account Manipulation',
  ]);

  // Rules 502 & 503: Wazuh wording (not Ossec)
  assert.equal(DEMO_RULE_CATALOG.managerStarted.ruleId, '502');
  assert.equal(
    DEMO_RULE_CATALOG.managerStarted.description,
    'Wazuh server started.',
  );
  assert.equal(DEMO_RULE_CATALOG.agentStarted.ruleId, '503');
  assert.equal(
    DEMO_RULE_CATALOG.agentStarted.description,
    'Wazuh agent started.',
  );

  // Rule 60204: level 10, MITRE T1110, correlated within <= 120s of 8x Rule 60122 failures
  assert.equal(DEMO_RULE_CATALOG.multipleLogonFailures.ruleId, '60204');
  assert.equal(DEMO_RULE_CATALOG.multipleLogonFailures.level, 10);
  assert.deepEqual(DEMO_RULE_CATALOG.multipleLogonFailures.mitre?.id, ['T1110']);

  const dataset = generateDemoDataset({
    referenceTime: new Date('2026-11-18T15:00:00.000Z'),
  });
  const byId = new Map(dataset.alerts.map((hit) => [hit._id, hit]));
  const firstFail = byId.get(DEMO_SCENARIO_ALERT_IDS.case01Failures[0]);
  const lastFail = byId.get(DEMO_SCENARIO_ALERT_IDS.case01Failures[7]);
  const burst = byId.get(DEMO_SCENARIO_ALERT_IDS.case01Burst);

  assert.ok(firstFail && lastFail && burst);
  const tFirst = parseRawTimestampMs(firstFail._source?.timestamp);
  const tLast = parseRawTimestampMs(lastFail._source?.timestamp);
  const tBurst = parseRawTimestampMs(burst._source?.timestamp);
  assert.ok(tFirst !== null && tLast !== null && tBurst !== null);

  assert.ok(tBurst >= tLast, 'Rule 60204 must occur at or after the 8th 60122 failure');
  assert.ok(
    tBurst - tFirst <= 120_000,
    `Rule 60204 burst span (${tBurst - tFirst}ms) must be within Wazuh 120s correlation timeframe`,
  );
});

test('Stage 4: DemoSocProvider clearly identifies Demo Mode, never fakes latency/TLS, and makes zero network requests', async () => {
  const originalFetch = globalThis.fetch;
  let fetchCallCount = 0;
  globalThis.fetch = (async () => {
    fetchCallCount += 1;
    throw new Error('Network call attempted in Demo Mode');
  }) as typeof fetch;

  try {
    const ref = new Date('2026-11-18T15:00:00.000Z');
    const storage = createMemoryStorage();
    resetSessionDemoDatasetForTesting();
    const provider = new DemoSocProvider({ storage, now: () => ref });

    const overview = await provider.fetchSocOverview('24h');
    assert.equal(overview.connection.state, 'demo');
    assert.equal(overview.connection.label, 'Demo Mode');
    assert.equal(overview.indexerConnection.state, 'demo');
    assert.equal(overview.indexerConnection.label, 'Dataset: Local (30d)');

    const alerts = await provider.fetchPaginatedAlerts({
      range: '7d',
      severity: 'all',
      agent: 'all',
      search: '',
      page: 1,
      pageSize: 25,
    });
    assert.equal(alerts.indexerConnection.state, 'demo');

    await provider.exportAlertsCsv({
      range: '24h',
      severity: 'all',
      agent: 'all',
      search: '',
    });

    const endpoints = await provider.fetchEndpointsInventory();
    assert.equal(endpoints.connection.state, 'demo');

    const epAlerts = await provider.fetchEndpointAlerts('002', '30d');
    assert.equal(epAlerts.indexerConnection.state, 'demo');

    const net = await provider.fetchNetworkLiveSnapshot('24h');
    assert.equal(net.managerConnection.state, 'demo');
    assert.equal(net.indexerConnection.state, 'demo');

    const { dataset } = getSessionDemoDataset(ref, storage);
    const cases = buildDemoInvestigations(dataset);
    const refs = cases[0].alertRefs.map((r) => r.documentId ?? r.alertId);
    const ev = await provider.fetchInvestigationEvidence(refs);
    assert.equal(ev.indexerConnection.state, 'demo');
    assert.equal(ev.evidence.length, refs.length);

    const md = buildInvestigationMarkdownReport(cases[0], ev.evidence, ev.missingRefs, {
      isDemoMode: true,
    });
    assert.ok(md.includes('Demo Mode Notice'));
    assert.ok(md.includes('Verified in Demo Dataset'));

    const diag = await provider.fetchSystemDiagnostics();
    assert.equal(diag.dataMode, 'demo');
    assert.equal(diag.wazuhManager.connection.state, 'demo');
    assert.equal(diag.wazuhIndexer.connection.state, 'demo');
    assert.equal(diag.wazuhManager.latencyMs, null);
    assert.equal(diag.wazuhIndexer.latencyMs, null);
    assert.equal(diag.securityChecks.managerTlsConfigured, false);
    assert.equal(diag.securityChecks.indexerTlsConfigured, false);
    assert.equal(diag.securityChecks.loopbackOnlyBff, false);

    assert.equal(fetchCallCount, 0);
  } finally {
    globalThis.fetch = originalFetch;
    resetSessionDemoDatasetForTesting();
  }
});

test('Final Polish: demo investigations use PT-BR analyst content while keeping Wazuh rules and technical IDs untranslated', () => {
  const ref = new Date('2026-11-18T15:00:00.000Z');
  const dataset = generateDemoDataset({ referenceTime: ref });
  const cases = buildDemoInvestigations(dataset);
  const [case01, case02] = cases;

  // Exact PT-BR titles
  assert.equal(case01.id, DEMO_INVESTIGATION_IDS.case01);
  assert.equal(
    case01.title,
    'Atividade suspeita de autenticação — NEXUS-WIN02',
  );
  assert.equal(case01.status, 'investigating');
  assert.equal(case01.conclusion, '');
  assert.match(case01.description, /falhas consecutivas de autenticação/i);
  assert.match(case01.description, /MITRE ATT&CK T1110/);
  assert.match(case01.description, /Não há evidência de comprometimento/i);
  assert.ok(
    case01.analystNotes.every((n) =>
      /(Triagem|Análise|Recomendações)/.test(n.content),
    ),
  );

  // Original Wazuh rule descriptions on linked refs stay in English
  assert.ok(
    case01.alertRefs.some(
      (r) =>
        r.ruleId === '60122' &&
        r.description === 'Logon failure - Unknown user or bad password.',
    ),
  );
  assert.ok(
    case01.alertRefs.some(
      (r) =>
        r.ruleId === '60204' &&
        r.description === 'Multiple Windows Logon Failures.',
    ),
  );

  assert.equal(case02.id, DEMO_INVESTIGATION_IDS.case02);
  assert.equal(
    case02.title,
    'Criação autorizada de conta no Active Directory — NEXUS-WS01',
  );
  assert.equal(case02.status, 'resolved');
  assert.match(case02.description, /Active Directory/);
  assert.match(case02.description, /Rule 60109/);
  assert.match(case02.description, /MITRE ATT&CK T1098/);
  assert.match(case02.conclusion, /atividade administrativa autorizada/i);
  assert.ok(
    case02.alertRefs.some(
      (r) =>
        r.ruleId === '60109' &&
        r.description === 'User account enabled or created.',
    ),
  );
  assert.ok(
    case02.alertRefs.some(
      (r) => r.ruleId === '60110' && r.description === 'User account changed.',
    ),
  );

  // Restore Demo Cases reloads PT-BR titles cleanly
  const storage = createMemoryStorage();
  const restored = resetDemoInvestigationsStorage(dataset, storage);
  assert.equal(
    restored[0].title,
    'Atividade suspeita de autenticação — NEXUS-WIN02',
  );
  assert.equal(
    restored[1].title,
    'Criação autorizada de conta no Active Directory — NEXUS-WS01',
  );
});

test('Final Polish: DemoSocProvider caches monitored hits/endpoints safely and clears cache on setDataset(null)', async () => {
  const ref = new Date('2026-11-18T15:00:00.000Z');
  const dataset = generateDemoDataset({ referenceTime: ref });
  const provider = new DemoSocProvider({ dataset, now: () => ref });

  const overviewA = await provider.fetchSocOverview('30d');
  const overviewB = await provider.fetchSocOverview('30d');
  const network = await provider.fetchNetworkLiveSnapshot('30d');

  assert.equal(overviewA.totalAlerts, overviewB.totalAlerts);
  assert.equal(overviewA.totalAlerts, network.totalAlertsInRange);
  assert.equal(overviewA.endpointSummary.total, 3);

  // Clearing dataset resets internal caches cleanly
  provider.setDataset(null);
  assert.equal(provider.hasDataset(), false);
  const clearedOverview = await provider.fetchSocOverview('30d');
  assert.equal(clearedOverview.connection.state, 'unconfigured');
  assert.equal(clearedOverview.totalAlerts, null);
  assert.equal(clearedOverview.endpointSummary.total, null);
});
