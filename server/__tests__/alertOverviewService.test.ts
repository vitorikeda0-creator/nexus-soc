import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import {
  NEXUS_SEVERITY_RANGES,
  classifyWazuhRuleLevel,
} from '../../src/config/severityClassification.ts';
import { createBffServer } from '../app.ts';
import type { HttpTransportFn } from '../clients/wazuhClient.ts';
import { WazuhIndexerClient } from '../clients/wazuhIndexerClient.ts';
import {
  assertAuthorizedAlertIndexPattern,
  loadWazuhIndexerRuntimeConfig,
  type WazuhIndexerRuntimeConfig,
} from '../config/env.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import {
  buildWazuhAlertSearchQuery,
  getOverviewAlertsSnapshot,
} from '../services/alertOverviewService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  THREE_ACTIVE_AGENTS_LIST,
  THREE_ACTIVE_AGENTS_SUMMARY,
  ZERO_INDEXER_ALERTS_SEARCH_RESPONSE,
} from './fixtures/wazuhFixtures.ts';

function createDummyIndexerConfig(
  overrides: Partial<WazuhIndexerRuntimeConfig> = {},
): WazuhIndexerRuntimeConfig {
  return {
    indexerUrl: 'https://127.0.0.1:19200',
    indexerUser: 'indexer-readonly-test',
    indexerPassword: 'test-only-placeholder',
    caCertPath: './certs/wazuh-indexer-ca.pem',
    caCertPem: '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n',
    indexPattern: 'wazuh-alerts-*',
    tlsServername: '127.0.0.1',
    expectedCertCn: 'wazuh-indexer',
    timeoutMs: 8000,
    ...overrides,
  };
}

test('centralized NEXUS SOC severity classification maps rule.level ranges accurately', () => {
  assert.equal(NEXUS_SEVERITY_RANGES.critical.minLevel, 12);
  assert.equal(NEXUS_SEVERITY_RANGES.critical.maxLevel, null);
  assert.equal(NEXUS_SEVERITY_RANGES.critical.openSearchTo, undefined);
  assert.equal(NEXUS_SEVERITY_RANGES.high.minLevel, 8);
  assert.equal(NEXUS_SEVERITY_RANGES.high.maxLevel, 11);
  assert.equal(NEXUS_SEVERITY_RANGES.medium.minLevel, 5);
  assert.equal(NEXUS_SEVERITY_RANGES.medium.maxLevel, 7);
  assert.equal(NEXUS_SEVERITY_RANGES.low.minLevel, 0);
  assert.equal(NEXUS_SEVERITY_RANGES.low.maxLevel, 4);

  assert.equal(classifyWazuhRuleLevel(0), 'low');
  assert.equal(classifyWazuhRuleLevel(4), 'low');
  assert.equal(classifyWazuhRuleLevel(5), 'medium');
  assert.equal(classifyWazuhRuleLevel(7), 'medium');
  assert.equal(classifyWazuhRuleLevel(8), 'high');
  assert.equal(classifyWazuhRuleLevel(11), 'high');
  assert.equal(classifyWazuhRuleLevel(12), 'critical');
  assert.equal(classifyWazuhRuleLevel(15), 'critical');
  assert.equal(classifyWazuhRuleLevel(16), 'critical');
});

test('maps 4,265 alerts, severity buckets, empty histogram intervals, and latest hits', async () => {
  const fixedNow = new Date('2026-11-17T13:00:00.000Z');
  const client: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const snapshot = await getOverviewAlertsSnapshot(
    client,
    '24h',
    () => fixedNow,
  );

  assert.equal(snapshot.indexerConnection.connected, true);
  assert.equal(snapshot.indexerConnection.state, 'connected');
  assert.equal(snapshot.indexerConnection.label, 'Indexer: Connected');
  assert.equal(snapshot.totalAlerts, 4265);

  assert.deepEqual(snapshot.severitySummary, {
    critical: 12,
    high: 123,
    medium: 720,
    low: 3410,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  });

  // 8 buckets of 3h across 24h, including the missing 18h bucket filled with 0
  assert.equal(snapshot.alertTrend.length, 8);
  const bucket18h = snapshot.alertTrend.find((pt) => pt.hour === '18h');
  assert.deepEqual(bucket18h, { hour: '18h', count: 0 });
  const bucket03h = snapshot.alertTrend.find((pt) => pt.hour === '03h');
  assert.deepEqual(bucket03h, { hour: '03h', count: 0 });
  const bucket09h = snapshot.alertTrend.find((pt) => pt.hour === '09h');
  assert.deepEqual(bucket09h, { hour: '09h', count: 1030 });

  assert.equal(snapshot.recentAlerts.length, 4);
  assert.deepEqual(snapshot.recentAlerts[0], {
    id: '1763384100.10001',
    severity: 'critical',
    ruleLevel: 13,
    description: 'Multiple Windows Administrador logon failures',
    agent: 'NEXUS-WS01',
    agentId: '002',
    timestamp: '2026-11-17 12:55:00 UTC',
    eventId: '60204',
  });
  assert.equal(snapshot.recentAlerts[1].severity, 'high');
  assert.equal(snapshot.recentAlerts[2].severity, 'medium');
  assert.equal(snapshot.recentAlerts[3].severity, 'low');
});

test('distinguishes zero alerts (0) from unavailable data (null)', async () => {
  const fixedNow = new Date('2026-11-17T13:00:00.000Z');
  const zeroClient: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return ZERO_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const zeroSnap = await getOverviewAlertsSnapshot(
    zeroClient,
    '7d',
    () => fixedNow,
  );

  assert.equal(zeroSnap.indexerConnection.connected, true);
  assert.equal(zeroSnap.indexerConnection.state, 'no_data');
  assert.equal(zeroSnap.indexerConnection.label, 'Indexer: 0 Alerts');
  assert.equal(zeroSnap.totalAlerts, 0);
  assert.deepEqual(zeroSnap.severitySummary, {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  });
  assert.equal(zeroSnap.alertTrend.length, 7);
  assert.equal(
    zeroSnap.alertTrend.every((pt) => pt.count === 0),
    true,
  );
  assert.equal(zeroSnap.recentAlerts.length, 0);
});

test('differentiates Indexer unconfigured, auth_error, tls_error, unreachable, and invalid_response', async () => {
  const cases: {
    code: WazuhErrorCode;
    expectedState: string;
    expectedLabel: string;
  }[] = [
    {
      code: 'UNCONFIGURED',
      expectedState: 'unconfigured',
      expectedLabel: 'Indexer: Unconfigured',
    },
    {
      code: 'AUTH_ERROR',
      expectedState: 'auth_error',
      expectedLabel: 'Indexer: Auth Failed',
    },
    {
      code: 'TLS_ERROR',
      expectedState: 'tls_error',
      expectedLabel: 'Indexer: TLS Error',
    },
    {
      code: 'UNREACHABLE',
      expectedState: 'unreachable',
      expectedLabel: 'Indexer: Unreachable',
    },
    {
      code: 'INVALID_RESPONSE',
      expectedState: 'invalid_response',
      expectedLabel: 'Indexer: Invalid Response',
    },
  ];

  for (const testCase of cases) {
    const failingClient: WazuhIndexerSearchClient = {
      async searchAlerts() {
        throw new WazuhClientError(testCase.code, `${testCase.code} detail`);
      },
    };

    const snap = await getOverviewAlertsSnapshot(failingClient, '30d');
    assert.equal(snap.indexerConnection.connected, false);
    assert.equal(snap.indexerConnection.state, testCase.expectedState);
    assert.equal(snap.indexerConnection.label, testCase.expectedLabel);
    assert.equal(snap.totalAlerts, null);
    assert.deepEqual(snap.severitySummary, {
      critical: null,
      high: null,
      medium: null,
      low: null,
      deltas: {
        critical: null,
        high: null,
        medium: null,
        low: null,
      },
    });
    assert.equal(snap.alertTrend.length, 30);
    assert.equal(
      snap.alertTrend.every((pt) => pt.count === null),
      true,
    );
    assert.equal(snap.recentAlerts.length, 0);
  }
});

test('WazuhIndexerClient restricts index pattern to wazuh-alerts-* and validates response structure', async () => {
  assert.throws(
    () => assertAuthorizedAlertIndexPattern('_all'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNCONFIGURED',
  );
  assert.throws(
    () => assertAuthorizedAlertIndexPattern('.opendistro_security'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNCONFIGURED',
  );
  assert.throws(
    () => assertAuthorizedAlertIndexPattern('wazuh-alerts-*/../secret'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNCONFIGURED',
  );
  assert.doesNotThrow(() => assertAuthorizedAlertIndexPattern('wazuh-alerts-*'));

  assert.throws(
    () =>
      loadWazuhIndexerRuntimeConfig({
        NODE_TLS_REJECT_UNAUTHORIZED: '0',
      }),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'TLS_ERROR',
  );

  let capturedUrl = '';
  let capturedMethod = '';
  const transport: HttpTransportFn = async ({ url, method, headers, body }) => {
    capturedUrl = `${url.pathname}${url.search}`;
    capturedMethod = method;
    assert.match(headers.Authorization ?? '', /^Basic /);
    assert.ok(body && body.includes('alerts_over_time'));
    return {
      statusCode: 200,
      body: JSON.stringify(SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE),
    };
  };

  const client = new WazuhIndexerClient(createDummyIndexerConfig(), {
    transport,
  });
  const query = buildWazuhAlertSearchQuery('24h');
  const res = await client.searchAlerts(query);
  assert.equal(capturedMethod, 'POST');
  assert.equal(capturedUrl, '/wazuh-alerts-*/_search?ignore_unavailable=true');
  assert.equal(res.hits?.hits?.length, 4);

  // Malformed OpenSearch structure (missing aggregations)
  const badStructureClient = new WazuhIndexerClient(
    createDummyIndexerConfig(),
    {
      transport: async () => ({
        statusCode: 200,
        body: JSON.stringify({ hits: { hits: [] } }),
      }),
    },
  );
  await assert.rejects(
    () => badStructureClient.searchAlerts(query),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'INVALID_RESPONSE',
  );
});

test('BFF serves /api/overview/alerts?range=7d and independent health states', async () => {
  const managerClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return THREE_ACTIVE_AGENTS_LIST;
    },
  };

  let requestedRange = '';
  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const server = createBffServer(
    () => getOverviewAgentsSnapshot(managerClient),
    (range) => {
      requestedRange = range;
      return getOverviewAlertsSnapshot(indexerClient, range);
    },
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const alertsRes = await fetch(`${baseUrl}/api/overview/alerts?range=7d`);
    assert.equal(alertsRes.status, 200);
    assert.equal(requestedRange, '7d');

    const alertsBody = await alertsRes.text();
    assert.equal(alertsBody.includes('Authorization'), false);
    assert.equal(alertsBody.includes('test-only-placeholder'), false);

    const parsedAlerts = JSON.parse(alertsBody) as {
      indexerConnection: { connected: boolean; label: string };
      totalAlerts: number;
      timeRange: string;
    };
    assert.equal(parsedAlerts.indexerConnection.connected, true);
    assert.equal(parsedAlerts.totalAlerts, 4265);
    assert.equal(parsedAlerts.timeRange, '7d');

    const healthRes = await fetch(`${baseUrl}/api/health`);
    const healthJson = (await healthRes.json()) as {
      connected: boolean;
      indexer?: { connected: boolean; label: string };
    };
    assert.equal(healthJson.connected, true);
    assert.equal(healthJson.indexer?.connected, true);
    assert.equal(healthJson.indexer?.label, 'Indexer: Connected');
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
