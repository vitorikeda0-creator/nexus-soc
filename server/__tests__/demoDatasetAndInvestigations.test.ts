import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_DEMO_REFERENCE_TIME_ISO,
  DEMO_AD_DOMAIN,
  DEMO_DATASET_SEED,
  DEMO_INVESTIGATION_IDS,
  DEMO_RULE_CATALOG,
  buildDemoInvestigations,
  generateDemoDataset,
  getSessionDemoDataset,
  initializeDemoInvestigationsStorage,
  resetDemoInvestigationsStorage,
  resetSessionDemoDatasetForTesting,
} from '../../src/demo/index.ts';
import {
  EXCLUDED_MANAGER_AGENT_ID,
  parseRawTimestampMs,
  sumSeveritySummary,
  validateWazuhDemoDataset,
} from '../../src/domain/index.ts';
import { DemoSocProvider } from '../../src/services/providers/demoSocProvider.ts';
import {
  DEFAULT_SOC_DATA_PROVIDER_MODE,
  createSocDataProvider,
} from '../../src/services/providers/providerSelector.ts';
import type { TimeRangeOption } from '../../src/types/soc.ts';
import { buildInvestigationMarkdownReport } from '../../src/utils/investigationMarkdown.ts';
import {
  DEMO_INVESTIGATION_STORAGE_KEY,
  INVESTIGATION_STORAGE_KEY,
  createInvestigationRecord,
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

const FIXED_REF = new Date(DEFAULT_DEMO_REFERENCE_TIME_ISO);

test('demo dataset generator is 100% deterministic for fixed seed and reference time, and session cache stays stable', () => {
  const first = generateDemoDataset({
    referenceTime: FIXED_REF,
    seed: DEMO_DATASET_SEED,
  });
  const second = generateDemoDataset({
    referenceTime: FIXED_REF,
    seed: DEMO_DATASET_SEED,
  });

  assert.equal(validateWazuhDemoDataset(first).valid, true);
  assert.deepEqual(first, second);

  resetSessionDemoDatasetForTesting();
  const s1 = getSessionDemoDataset();
  const s2 = getSessionDemoDataset();
  assert.equal(s1.dataset, s2.dataset);
  assert.equal(s1.referenceTime.getTime(), s2.referenceTime.getTime());
  resetSessionDemoDatasetForTesting();
});

test('demo dataset has unique alert identifiers, valid timestamps inside 30d window, and no PII or secrets', () => {
  const dataset = generateDemoDataset({ referenceTime: FIXED_REF });
  const refMs = FIXED_REF.getTime();
  const minAllowedMs = refMs - 30 * 24 * 60 * 60 * 1000;

  const docIds = new Set<string>();
  const sourceIds = new Set<string>();
  const allowedRuleIds = new Set<string>(
    Object.values(DEMO_RULE_CATALOG).map((spec) => spec.ruleId),
  );

  for (const hit of dataset.alerts) {
    assert.equal(docIds.has(hit._id), false, `Duplicate _id: ${hit._id}`);
    docIds.add(hit._id);

    const srcId = hit._source?.id;
    assert.ok(srcId, `Missing _source.id on ${hit._id}`);
    assert.equal(sourceIds.has(srcId), false, `Duplicate _source.id: ${srcId}`);
    sourceIds.add(srcId);

    const tsMs = parseRawTimestampMs(hit._source?.timestamp);
    assert.ok(tsMs !== null, `Invalid timestamp on ${hit._id}`);
    assert.ok(
      tsMs >= minAllowedMs && tsMs <= refMs,
      `Timestamp out of 30d window on ${hit._id}`,
    );

    const ruleId = String(hit._source?.rule?.id ?? '');
    assert.ok(
      allowedRuleIds.has(ruleId),
      `Unverified rule ID "${ruleId}" found on ${hit._id}`,
    );
  }

  // Verify no personal data, emails, passwords, or private keys in serialized dataset + investigations
  const investigations = buildDemoInvestigations(dataset);
  const serialized = JSON.stringify({ dataset, investigations });
  assert.equal(
    /BEGIN .*PRIVATE KEY|@gmail\.com|@hotmail\.com|@outlook\.com|WAZUH_API_PASSWORD|WAZUH_INDEXER_PASSWORD|Bearer [A-Za-z0-9._-]{20,}/i.test(
      serialized,
    ),
    false,
    'Sensitive or personal string detected in demo dataset/investigations',
  );
  assert.ok(serialized.includes(DEMO_AD_DOMAIN));
});

test('demo dataset maps official three lab agents and strictly excludes manager ID 000 across modules', async () => {
  const provider = new DemoSocProvider({ now: () => FIXED_REF });

  const endpoints = await provider.fetchEndpointsInventory();
  assert.equal(endpoints.connection.connected, true);
  assert.equal(endpoints.endpoints.length, 3);
  assert.equal(
    endpoints.endpoints.some((e) => e.id === EXCLUDED_MANAGER_AGENT_ID),
    false,
  );
  assert.deepEqual(
    endpoints.endpoints.map((e) => `${e.id}:${e.name}:${e.ip}`),
    [
      '001:NEXUS-WIN01:192.168.56.20',
      '002:NEXUS-WS01:192.168.56.10',
      '003:NEXUS-WIN02:192.168.56.21',
    ],
  );
  assert.deepEqual(endpoints.endpointSummary, {
    total: 3,
    active: 3,
    disconnected: 0,
    synchronized: 3,
    syncPercentage: 100,
  });

  // Endpoint alerts reject manager 000
  const mgrAlerts = await provider.fetchEndpointAlerts('000', '30d');
  assert.equal(mgrAlerts.indexerConnection.connected, false);
  assert.equal(mgrAlerts.totalAlerts, null);

  // Network excludes manager 000
  const network30d = await provider.fetchNetworkLiveSnapshot('30d');
  assert.equal(network30d.agentAlertCounts['000'], undefined);
  assert.equal(network30d.endpoints.length, 3);
});

test('Overview, Alerts, Endpoints, Network, and Trends share mathematically identical counts across 24h, 7d, and 30d', async () => {
  const provider = new DemoSocProvider({ now: () => FIXED_REF });
  const ranges: TimeRangeOption[] = ['24h', '7d', '30d'];
  const expectedBuckets: Record<TimeRangeOption, number> = {
    '24h': 8,
    '7d': 7,
    '30d': 30,
  };

  const totalsByRange: Record<TimeRangeOption, number> = {
    '24h': 0,
    '7d': 0,
    '30d': 0,
  };

  for (const range of ranges) {
    const overview = await provider.fetchSocOverview(range);
    const alerts = await provider.fetchPaginatedAlerts({
      range,
      severity: 'all',
      agent: 'all',
      search: '',
      page: 1,
      pageSize: 25,
    });
    const network = await provider.fetchNetworkLiveSnapshot(range);

    assert.equal(overview.alertTrend.length, expectedBuckets[range]);
    const trendSum = overview.alertTrend.reduce(
      (sum, pt) => sum + (pt.count ?? 0),
      0,
    );
    const sevSum = sumSeveritySummary(overview.severitySummary);
    const alertsSevSum = sumSeveritySummary(alerts.severitySummary);
    const perAgentSum = Object.values(network.agentAlertCounts).reduce(
      (sum, entry) => sum + entry.total,
      0,
    );

    assert.ok((overview.totalAlerts ?? 0) > 0, `Expected events in ${range}`);
    assert.equal(overview.totalAlerts, sevSum);
    assert.equal(overview.totalAlerts, trendSum);
    assert.equal(overview.totalAlerts, alerts.pagination.totalItems);
    assert.equal(overview.totalAlerts, alertsSevSum);
    assert.equal(overview.totalAlerts, network.totalAlertsInRange);
    assert.equal(overview.totalAlerts, perAgentSum);

    // Endpoint-specific queries match Network per-agent breakdown exactly
    for (const agentId of ['001', '002', '003']) {
      const epAlerts = await provider.fetchEndpointAlerts(agentId, range);
      assert.equal(
        epAlerts.totalAlerts,
        network.agentAlertCounts[agentId]?.total ?? 0,
      );
      assert.deepEqual(
        epAlerts.severitySummary,
        network.agentAlertCounts[agentId]?.severity,
      );
    }

    totalsByRange[range] = overview.totalAlerts ?? 0;
  }

  assert.ok(totalsByRange['24h'] < totalsByRange['7d']);
  assert.ok(totalsByRange['7d'] < totalsByRange['30d']);
});

test('DemoSocProvider supports real filters, search, pagination, and OWASP-safe CSV export without network calls', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    assert.fail('DemoSocProvider must never invoke globalThis.fetch');
  }) as typeof fetch;

  try {
    const provider = new DemoSocProvider({ now: () => FIXED_REF });

    // Multi-page pagination on 30d
    const page1 = await provider.fetchPaginatedAlerts({
      range: '30d',
      severity: 'all',
      agent: 'all',
      search: '',
      page: 1,
      pageSize: 25,
    });
    const page2 = await provider.fetchPaginatedAlerts({
      range: '30d',
      severity: 'all',
      agent: 'all',
      search: '',
      page: 2,
      pageSize: 25,
    });

    assert.ok(page1.pagination.totalPages >= 5);
    assert.equal(page1.alerts.length, 25);
    assert.equal(page2.alerts.length, 25);
    const p1Ids = new Set(page1.alerts.map((a) => a.id));
    assert.equal(
      page2.alerts.some((a) => p1Ids.has(a.id)),
      false,
    );

    // Search by Rule ID 60204 on NEXUS-WIN02
    const burstQuery = await provider.fetchPaginatedAlerts({
      range: '24h',
      severity: 'high',
      agent: 'NEXUS-WIN02',
      search: '60204',
      page: 1,
      pageSize: 25,
    });
    assert.equal(burstQuery.pagination.totalItems, 1);
    assert.equal(burstQuery.alerts[0].ruleId, '60204');
    assert.equal(burstQuery.alerts[0].agentName, 'NEXUS-WIN02');
    assert.deepEqual(burstQuery.alerts[0].mitre?.ids, ['T1110']);

    // CSV Export
    const csvExport = await provider.exportAlertsCsv({
      range: '7d',
      severity: 'medium',
      agent: 'all',
      search: '',
    });
    assert.ok(csvExport.exportedCount > 0);
    assert.equal(csvExport.exportedCount, csvExport.totalMatching);
    const lines = csvExport.csv.split('\r\n');
    assert.equal(
      lines[0],
      '"Timestamp","Severity","Event Description","Rule ID","Source Agent"',
    );
    assert.equal(lines.length, csvExport.exportedCount + 1);

    // Diagnostics runs locally without network
    const diag = await provider.fetchSystemDiagnostics();
    assert.equal(diag.backend.status, 'online');
    assert.equal(diag.wazuhManager.connection.connected, true);
    assert.equal(diag.wazuhIndexer.connection.connected, true);
    assert.equal(diag.wazuhIndexer.indexedAlertsTotal, page1.pagination.totalItems);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('two demo investigations resolve 100% of alertRefs, export clean Markdown, and stay isolated from live storage', async () => {
  const dataset = generateDemoDataset({ referenceTime: FIXED_REF });
  const provider = new DemoSocProvider({ dataset, now: () => FIXED_REF });
  const cases = buildDemoInvestigations(dataset);

  assert.equal(cases.length, 2);
  const [case01, case02] = cases;

  assert.equal(case01.id, DEMO_INVESTIGATION_IDS.case01);
  assert.equal(case01.status, 'investigating');
  assert.equal(case01.conclusion, '');
  assert.ok(case01.alertRefs.length >= 5);

  assert.equal(case02.id, DEMO_INVESTIGATION_IDS.case02);
  assert.equal(case02.status, 'resolved');
  assert.ok(case02.conclusion.length > 20);
  assert.equal(case02.alertRefs.length, 4);

  // Verify every single alertRef against DemoSocProvider evidence endpoint
  for (const inv of cases) {
    const refs = inv.alertRefs.map((r) => r.documentId ?? r.alertId);
    const ev = await provider.fetchInvestigationEvidence(refs);
    assert.equal(ev.indexerConnection.connected, true);
    assert.equal(ev.evidence.length, refs.length);
    assert.deepEqual(ev.missingRefs, []);

    const markdown = buildInvestigationMarkdownReport(
      inv,
      ev.evidence,
      ev.missingRefs,
    );
    assert.ok(markdown.includes(inv.id));
    assert.ok(markdown.includes('Verified in Indexer'));
  }

  // Storage isolation: live cases in INVESTIGATION_STORAGE_KEY must never mix with demo storage
  const storage = createMemoryStorage();
  createInvestigationRecord(
    {
      title: 'User Live Investigation',
      description: 'Created in live mode',
      priority: 'low',
    },
    storage,
    FIXED_REF,
  );

  const seededDemo = initializeDemoInvestigationsStorage(dataset, storage);
  assert.equal(seededDemo.length, 2);

  // Live storage remains untouched (only the 1 live record)
  const liveAfterSeed = loadInvestigationsFromStorage(
    storage,
    INVESTIGATION_STORAGE_KEY,
  );
  assert.equal(liveAfterSeed.length, 1);
  assert.equal(liveAfterSeed[0].title, 'User Live Investigation');

  // Calling initializeDemoInvestigationsStorage again does not overwrite user edits in demo storage
  storage.setItem(
    DEMO_INVESTIGATION_STORAGE_KEY,
    JSON.stringify({
      schemaVersion: 1,
      updatedAt: FIXED_REF.toISOString(),
      investigations: [seededDemo[0]],
    }),
  );
  const preservedDemo = initializeDemoInvestigationsStorage(dataset, storage);
  assert.equal(preservedDemo.length, 1);

  // Explicit reset restores both demo cases without altering live storage
  const resetDemo = resetDemoInvestigationsStorage(dataset, storage);
  assert.equal(resetDemo.length, 2);
  assert.equal(
    loadInvestigationsFromStorage(storage, INVESTIGATION_STORAGE_KEY).length,
    1,
  );
});

test('demo mode is default for portfolio builds and strictly separated from explicit live mode', () => {
  assert.equal(DEFAULT_SOC_DATA_PROVIDER_MODE, 'demo');
  const defaultProvider = createSocDataProvider({
    env: {},
    demoOptions: { now: () => FIXED_REF },
  });
  assert.equal(defaultProvider.mode, 'demo');

  const liveProvider = createSocDataProvider({
    env: { VITE_SOC_DATA_MODE: 'live' },
  });
  assert.equal(liveProvider.mode, 'live');
});
