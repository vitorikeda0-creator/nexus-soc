import assert from 'node:assert/strict';
import test from 'node:test';
import {
  OFFICIAL_LAB_HOSTS,
  aggregatePerAgentAlertsFromHits,
  buildAlertTrendFromHits,
  buildEndpointSummaryFromAgents,
  buildEndpointsListFromRaw,
  buildSafeAlertsCsv,
  filterMonitoredAlertHits,
  lookupEvidenceFromHits,
  queryPaginatedAlertsFromHits,
  validateWazuhDemoDataset,
  type WazuhDemoDataset,
  type WazuhIndexerHit,
} from '../../src/domain/index.ts';
import { DemoSocProvider } from '../../src/services/providers/demoSocProvider.ts';
import { LiveBffSocProvider } from '../../src/services/providers/liveBffProvider.ts';
import {
  DEFAULT_SOC_DATA_PROVIDER_MODE,
  createSocDataProvider,
  readConfiguredProviderMode,
  resolveSocDataProviderMode,
} from '../../src/services/providers/providerSelector.ts';
import { DemoProviderNotReadyError } from '../../src/services/providers/types.ts';
import { DETAILED_AGENTS_LIST_FIXTURE } from './fixtures/wazuhFixtures.ts';

function buildMinimalTestDataset(nowIso: string): WazuhDemoDataset {
  const nowMs = Date.parse(nowIso);
  const ts = (offsetMs: number) => new Date(nowMs - offsetMs).toISOString();

  const hits: WazuhIndexerHit[] = [
    // Manager #000 event (must be excluded from operational scopes)
    {
      _id: 'mgr-000-1',
      _index: 'wazuh-alerts-4.x-2026.11.18',
      _source: {
        id: '1763460000.0001',
        timestamp: ts(10 * 60 * 1000),
        rule: { id: '502', level: 13, description: 'Wazuh server started' },
        agent: { id: '000', name: 'wazuh-server', ip: '127.0.0.1' },
      },
    },
    // Critical on NEXUS-WS01 (002), 30 minutes ago
    {
      _id: 'doc-ws01-crit',
      _index: 'wazuh-alerts-4.x-2026.11.18',
      _source: {
        id: '1763460000.1001',
        timestamp: ts(30 * 60 * 1000),
        rule: {
          id: '60204',
          level: 13,
          description: 'Multiple Windows Administrator logon failures',
          mitre: {
            id: ['T1110'],
            tactic: ['Credential Access'],
            technique: ['Brute Force'],
          },
        },
        agent: { id: '002', name: 'NEXUS-WS01', ip: '192.168.56.10' },
      },
    },
    // High on NEXUS-WIN01 (001), 4 hours ago, with CSV formula prefix test
    {
      _id: 'doc-win01-high',
      _index: 'wazuh-alerts-4.x-2026.11.18',
      _source: {
        id: '1763460000.1002',
        timestamp: ts(4 * 60 * 60 * 1000),
        rule: {
          id: '92032',
          level: 10,
          description: '=Suspicious PowerShell encoded command execution',
        },
        agent: { id: '001', name: 'NEXUS-WIN01', ip: '192.168.56.20' },
      },
    },
    // Medium on NEXUS-WIN02 (003), 3 days ago (in 7d/30d, outside 24h)
    {
      _id: 'doc-win02-med',
      _index: 'wazuh-alerts-4.x-2026.11.15',
      _source: {
        id: '1763460000.1003',
        timestamp: ts(3 * 24 * 60 * 60 * 1000),
        rule: {
          id: '60106',
          level: 6,
          description: 'Windows Logon Success',
        },
        agent: { id: '003', name: 'NEXUS-WIN02', ip: '192.168.56.21' },
      },
    },
    // Low on NEXUS-WIN01 (001), 15 days ago (only in 30d)
    {
      _id: 'doc-win01-low',
      _index: 'wazuh-alerts-4.x-2026.11.03',
      _source: {
        id: '1763460000.1004',
        timestamp: ts(15 * 24 * 60 * 60 * 1000),
        rule: {
          id: '503',
          level: 3,
          description: 'Ossec agent started',
        },
        agent: { id: '001', name: 'NEXUS-WIN01', ip: '192.168.56.20' },
      },
    },
  ];

  return {
    metadata: {
      schemaVersion: 1,
      id: 'unit-test-dataset',
      origin: 'deterministic-demo',
      label: 'Unit Test Dataset',
      description: 'Test-only minimal dataset validating shared domain rules',
      generatedAt: nowIso,
      windowDays: 30,
    },
    agents: DETAILED_AGENTS_LIST_FIXTURE.data.affected_items,
    alerts: hits,
  };
}

test('official lab host mapping matches documented agents and IPs', () => {
  assert.equal(OFFICIAL_LAB_HOSTS.wazuhServer.ip, '192.168.56.40');
  assert.deepEqual(
    OFFICIAL_LAB_HOSTS.agents.map((a) => `${a.id}:${a.name}:${a.ip}`),
    [
      '001:NEXUS-WIN01:192.168.56.20',
      '002:NEXUS-WS01:192.168.56.10',
      '003:NEXUS-WIN02:192.168.56.21',
    ],
  );
});

test('isomorphic shared domain layer excludes manager 000 and enforces consistent filters, trends, and CSV protection', () => {
  const now = new Date('2026-11-18T12:00:00.000Z');
  const dataset = buildMinimalTestDataset(now.toISOString());

  // Validation
  assert.equal(validateWazuhDemoDataset(dataset).valid, true);
  assert.equal(validateWazuhDemoDataset({ metadata: null }).valid, false);

  // Agent normalization & summary exclude 000
  const { endpoints } = buildEndpointsListFromRaw(dataset.agents);
  assert.equal(endpoints.length, 3);
  assert.equal(
    endpoints.some((e) => e.id === '000'),
    false,
  );
  const summary = buildEndpointSummaryFromAgents(dataset.agents);
  assert.deepEqual(summary, {
    total: 3,
    active: 3,
    disconnected: 0,
    synchronized: 3,
    syncPercentage: 100,
  });

  // Monitored alert filtering excludes 000
  const monitored = filterMonitoredAlertHits(dataset.alerts);
  assert.equal(monitored.length, 4);

  // Trend produces exact 8 / 7 / 30 buckets and sums monitored counts accurately
  const trend24h = buildAlertTrendFromHits(dataset.alerts, '24h', now);
  const trend7d = buildAlertTrendFromHits(dataset.alerts, '7d', now);
  const trend30d = buildAlertTrendFromHits(dataset.alerts, '30d', now);
  assert.equal(trend24h.length, 8);
  assert.equal(trend7d.length, 7);
  assert.equal(trend30d.length, 30);
  assert.equal(
    trend24h.reduce((s, p) => s + (p.count ?? 0), 0),
    2,
  );
  assert.equal(
    trend7d.reduce((s, p) => s + (p.count ?? 0), 0),
    3,
  );
  assert.equal(
    trend30d.reduce((s, p) => s + (p.count ?? 0), 0),
    4,
  );

  // Paginated query preserves scoped_window severity counts and clamps page
  const pageResult = queryPaginatedAlertsFromHits(
    dataset.alerts,
    {
      range: '30d',
      severity: 'high',
      agent: 'all',
      search: '',
      page: 99,
      pageSize: 25,
    },
    now,
  );
  assert.equal(pageResult.pagination.page, 1);
  assert.equal(pageResult.pagination.totalItems, 1);
  assert.equal(pageResult.alerts[0].ruleId, '92032');
  // Scoped summary reflects all severities in 30d window
  assert.equal(pageResult.severitySummary.critical, 1);
  assert.equal(pageResult.severitySummary.high, 1);
  assert.equal(pageResult.severitySummary.medium, 1);
  assert.equal(pageResult.severitySummary.low, 1);

  // CSV export sanitizes leading '=' formula injection
  const csv = buildSafeAlertsCsv(pageResult.allMatchingRecords);
  assert.match(csv, /"'=Suspicious PowerShell encoded command execution"/);

  // Per-agent network aggregation excludes 000
  const perAgent = aggregatePerAgentAlertsFromHits(dataset.alerts, '30d', now);
  assert.equal(perAgent.totalAlertsInRange, 4);
  assert.equal(perAgent.agentAlertCounts['000'], undefined);
  assert.equal(perAgent.agentAlertCounts['001'].total, 2);
  assert.equal(perAgent.agentAlertCounts['002'].total, 1);
  assert.equal(perAgent.agentAlertCounts['003'].total, 1);

  // Evidence lookup resolves both _id and _source.id and flags missing refs
  const lookup = lookupEvidenceFromHits(dataset.alerts, [
    'doc-ws01-crit',
    '1763460000.1002',
    'missing-ref-999',
  ]);
  assert.equal(lookup.evidence.length, 2);
  assert.deepEqual(lookup.missingRefs, ['missing-ref-999']);
});

test('providerSelector defaults to demo in Stage 4 portfolio mode, supports explicit live mode, and forbids silent fallback', () => {
  assert.equal(DEFAULT_SOC_DATA_PROVIDER_MODE, 'demo');
  assert.equal(resolveSocDataProviderMode(undefined), 'demo');
  assert.equal(resolveSocDataProviderMode(''), 'demo');
  assert.equal(resolveSocDataProviderMode('live'), 'live');
  assert.equal(resolveSocDataProviderMode('LIVE'), 'live');
  assert.equal(resolveSocDataProviderMode('DEMO'), 'demo');
  assert.equal(readConfiguredProviderMode({ VITE_SOC_DATA_MODE: 'live' }), 'live');
  assert.equal(readConfiguredProviderMode({ VITE_SOC_DATA_MODE: 'demo' }), 'demo');
  assert.equal(readConfiguredProviderMode({}), 'demo');

  assert.throws(
    () => resolveSocDataProviderMode('invalid-mode'),
    /Invalid VITE_SOC_DATA_MODE/,
  );

  const liveProvider = createSocDataProvider({ mode: 'live' });
  const demoProvider = createSocDataProvider({ mode: 'demo' });
  assert.equal(liveProvider.mode, 'live');
  assert.equal(demoProvider.mode, 'demo');
});

test('LiveBffSocProvider never falls back to simulated data on BFF failure and propagates AbortError', async () => {
  const failingFetch: typeof fetch = async () => {
    throw new TypeError('fetch failed');
  };
  const provider = new LiveBffSocProvider({
    fetchImpl: failingFetch,
    now: () => new Date('2026-11-18T12:00:00.000Z'),
  });

  const overview = await provider.fetchSocOverview('24h');
  assert.equal(overview.connection.connected, false);
  assert.equal(overview.connection.state, 'bff_unreachable');
  assert.equal(overview.indexerConnection.connected, false);
  assert.equal(overview.indexerConnection.state, 'bff_unreachable');
  assert.equal(overview.endpointSummary.total, null);
  assert.equal(overview.severitySummary.critical, null);
  assert.equal(overview.recentAlerts.length, 0);

  // AbortError must propagate cleanly
  const controller = new AbortController();
  controller.abort();
  const abortingFetch: typeof fetch = async () => {
    throw new DOMException('Aborted', 'AbortError');
  };
  const abortProvider = new LiveBffSocProvider({ fetchImpl: abortingFetch });
  await assert.rejects(
    () => abortProvider.fetchEndpointsInventory(controller.signal),
    (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
  );
});

test('DemoSocProvider without loaded dataset explicitly reports unconfigured state and never fabricates metrics', async () => {
  const provider = new DemoSocProvider({
    dataset: null,
    now: () => new Date('2026-11-18T12:00:00.000Z'),
  });
  assert.equal(provider.mode, 'demo');
  assert.equal(provider.hasDataset(), false);

  const overview = await provider.fetchSocOverview('24h');
  assert.equal(overview.connection.connected, false);
  assert.equal(overview.connection.state, 'unconfigured');
  assert.equal(overview.indexerConnection.connected, false);
  assert.equal(overview.indexerConnection.state, 'unconfigured');
  assert.equal(overview.totalAlerts, null);
  assert.equal(overview.endpointSummary.total, null);
  assert.equal(overview.recentAlerts.length, 0);
  assert.equal(overview.plannedVlans.length, 3);

  const alerts = await provider.fetchPaginatedAlerts({
    range: '24h',
    severity: 'all',
    agent: 'all',
    search: '',
    page: 1,
    pageSize: 25,
  });
  assert.equal(alerts.indexerConnection.connected, false);
  assert.equal(alerts.indexerConnection.state, 'unconfigured');
  assert.equal(alerts.alerts.length, 0);

  await assert.rejects(
    () =>
      provider.exportAlertsCsv({
        range: '24h',
        severity: 'all',
        agent: 'all',
        search: '',
      }),
    DemoProviderNotReadyError,
  );

  const endpoints = await provider.fetchEndpointsInventory();
  assert.equal(endpoints.connection.connected, false);
  assert.equal(endpoints.connection.state, 'unconfigured');
  assert.equal(endpoints.endpoints.length, 0);

  const endpointAlerts = await provider.fetchEndpointAlerts('002', '24h');
  assert.equal(endpointAlerts.indexerConnection.connected, false);
  assert.equal(endpointAlerts.indexerConnection.state, 'unconfigured');

  const network = await provider.fetchNetworkLiveSnapshot('24h');
  assert.equal(network.managerConnection.connected, false);
  assert.equal(network.indexerConnection.connected, false);
  assert.equal(network.totalAlertsInRange, null);

  const evidence = await provider.fetchInvestigationEvidence(['doc-1']);
  assert.equal(evidence.indexerConnection.connected, false);
  assert.equal(evidence.indexerConnection.state, 'unconfigured');

  const diag = await provider.fetchSystemDiagnostics();
  assert.equal(diag.backend.status, 'unreachable');
  assert.equal(diag.wazuhManager.connection.state, 'unconfigured');
  assert.equal(diag.wazuhIndexer.connection.state, 'unconfigured');
});

test('DemoSocProvider executes all six module contracts cleanly when a validated dataset is injected', async () => {
  const now = new Date('2026-11-18T12:00:00.000Z');
  const dataset = buildMinimalTestDataset(now.toISOString());
  const provider = new DemoSocProvider({
    dataset,
    now: () => now,
  });

  assert.equal(provider.hasDataset(), true);

  const overview = await provider.fetchSocOverview('30d');
  assert.equal(overview.connection.connected, true);
  assert.equal(overview.indexerConnection.connected, true);
  assert.equal(overview.totalAlerts, 4);
  assert.equal(overview.endpointSummary.total, 3);
  assert.equal(overview.endpointSummary.syncPercentage, 100);
  assert.equal(overview.recentAlerts.length, 4);

  const alerts = await provider.fetchPaginatedAlerts({
    range: '30d',
    severity: 'all',
    agent: 'NEXUS-WIN01',
    search: 'PowerShell',
    page: 1,
    pageSize: 25,
  });
  assert.equal(alerts.pagination.totalItems, 1);
  assert.equal(alerts.alerts[0].agentId, '001');

  const csvRes = await provider.exportAlertsCsv({
    range: '30d',
    severity: 'all',
    agent: 'NEXUS-WIN01',
    search: 'PowerShell',
  });
  assert.equal(csvRes.exportedCount, 1);
  assert.match(csvRes.csv, /"'=Suspicious PowerShell/);

  const endpoints = await provider.fetchEndpointsInventory();
  assert.equal(endpoints.endpoints.length, 3);
  assert.equal(endpoints.endpoints[0].id, '001');
  assert.equal(endpoints.endpoints[1].id, '002');
  assert.equal(endpoints.endpoints[2].id, '003');

  const epAlerts = await provider.fetchEndpointAlerts('002', '30d');
  assert.equal(epAlerts.totalAlerts, 1);
  assert.equal(epAlerts.severitySummary.critical, 1);

  const net = await provider.fetchNetworkLiveSnapshot('30d');
  assert.equal(net.totalAlertsInRange, 4);
  assert.equal(net.agentAlertCounts['002'].total, 1);

  const ev = await provider.fetchInvestigationEvidence([
    'doc-ws01-crit',
    'non-existent',
  ]);
  assert.equal(ev.evidence.length, 1);
  assert.deepEqual(ev.missingRefs, ['non-existent']);

  const diag = await provider.fetchSystemDiagnostics();
  assert.equal(diag.backend.status, 'online');
  assert.equal(diag.wazuhManager.agentSummary.active, 3);
  assert.equal(diag.wazuhIndexer.indexedAlertsTotal, 4);
});

