import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createBffServer } from '../app.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import { getOverviewAlertsSnapshot } from '../services/alertOverviewService.ts';
import {
  exportFilteredAlertsCsv,
  getPaginatedAlertsSnapshot,
} from '../services/alertsModuleService.ts';
import {
  buildEndpointSpecificAlertsQuery,
  getEndpointAlertsSnapshot,
  getEndpointsModuleSnapshot,
  validateEndpointAgentId,
} from '../services/endpointsModuleService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  DETAILED_AGENTS_LIST_FIXTURE,
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  THREE_ACTIVE_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

test('getEndpointsModuleSnapshot dynamically maps agent OS, IP, version, sync, and keep-alive from GET /agents', async () => {
  const client: WazuhApiClient = {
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

  const snapshot = await getEndpointsModuleSnapshot(client);

  assert.equal(snapshot.connection.connected, true);
  assert.deepEqual(snapshot.endpointSummary, {
    total: 3,
    active: 3,
    disconnected: 0,
    synchronized: 3,
    syncPercentage: 100,
  });

  // Excludes manager 000 dynamically
  assert.equal(snapshot.endpoints.length, 3);
  assert.equal(
    snapshot.endpoints.some((ep) => ep.id === '000'),
    false,
  );

  // Dynamic OS list extracted from returned endpoints
  assert.deepEqual(snapshot.availableOsList, [
    'Microsoft Windows 10 Pro',
    'Microsoft Windows Server 2016 Standard Evaluation',
  ]);

  const ws01 = snapshot.endpoints.find((ep) => ep.id === '002');
  assert.ok(ws01);
  assert.equal(ws01.name, 'NEXUS-WS01');
  assert.equal(ws01.ip, '192.168.56.10');
  assert.equal(ws01.version, 'Wazuh v4.14.10');
  assert.equal(ws01.status, 'active');
  assert.equal(ws01.groupConfigStatus, 'synced');
  assert.deepEqual(ws01.groups, ['default']);
  assert.equal(ws01.lastKeepAlive, '2026-11-18 12:00:16 UTC');
  assert.equal(
    ws01.os.displayName,
    'Microsoft Windows Server 2016 Standard Evaluation',
  );
  assert.equal(ws01.os.version, '10.0.14393.693');
  assert.equal(ws01.os.arch, 'x86_64');
});

test('getEndpointsModuleSnapshot returns empty dynamic list (no hardcoded endpoints) when Manager is offline', async () => {
  const failingClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      throw new WazuhClientError('UNREACHABLE', 'Manager offline');
    },
    async getAgentsList() {
      throw new WazuhClientError('UNREACHABLE', 'Manager offline');
    },
  };

  const snapshot = await getEndpointsModuleSnapshot(failingClient);
  assert.equal(snapshot.connection.connected, false);
  assert.equal(snapshot.connection.state, 'unreachable');
  assert.equal(snapshot.endpoints.length, 0);
  assert.equal(snapshot.availableOsList.length, 0);
  assert.equal(snapshot.endpointSummary.total, null);
});

test('getEndpointAlertsSnapshot validates agentId, filters by agent.id, and handles Indexer failure independently', async () => {
  assert.throws(
    () => validateEndpointAgentId('../001'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'INVALID_RESPONSE',
  );
  assert.equal(validateEndpointAgentId('002'), '002');

  const query = buildEndpointSpecificAlertsQuery(
    '002',
    '7d',
    new Date('2026-11-18T12:00:00.000Z'),
  );
  const queryJson = JSON.stringify(query);
  assert.match(queryJson, /"agent\.id":"002"/);

  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const alertSnap = await getEndpointAlertsSnapshot(
    indexerClient,
    '002',
    '7d',
  );
  assert.equal(alertSnap.indexerConnection.connected, true);
  assert.equal(alertSnap.agentId, '002');
  assert.equal(alertSnap.timeRange, '7d');
  assert.equal(alertSnap.totalAlerts, 4265);
  assert.equal(alertSnap.severitySummary.high, 123);
  assert.equal(alertSnap.recentAlerts.length, 4);

  // Independent Indexer failure returns unavailable alert metrics without throwing
  const failingIndexer: WazuhIndexerSearchClient = {
    async searchAlerts() {
      throw new WazuhClientError('UNREACHABLE', 'Indexer tunnel down');
    },
  };
  const failedAlerts = await getEndpointAlertsSnapshot(
    failingIndexer,
    '002',
    '24h',
  );
  assert.equal(failedAlerts.indexerConnection.connected, false);
  assert.equal(failedAlerts.indexerConnection.state, 'unreachable');
  assert.equal(failedAlerts.totalAlerts, null);
  assert.equal(failedAlerts.severitySummary.critical, null);
  assert.equal(failedAlerts.recentAlerts.length, 0);
});

test('BFF exposes /api/endpoints and /api/endpoints/:agentId/alerts', async () => {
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
    async searchAlerts() {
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
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const epRes = await fetch(`${baseUrl}/api/endpoints`);
    assert.equal(epRes.status, 200);
    const epPayload = (await epRes.json()) as {
      endpoints: { id: string; ip: string }[];
      availableOsList: string[];
    };
    assert.equal(epPayload.endpoints.length, 3);
    assert.equal(epPayload.availableOsList.length, 2);

    const epAlertsRes = await fetch(
      `${baseUrl}/api/endpoints/002/alerts?range=7d`,
    );
    assert.equal(epAlertsRes.status, 200);
    const epAlertsPayload = (await epAlertsRes.json()) as {
      agentId: string;
      timeRange: string;
      totalAlerts: number;
    };
    assert.equal(epAlertsPayload.agentId, '002');
    assert.equal(epAlertsPayload.timeRange, '7d');
    assert.equal(epAlertsPayload.totalAlerts, 4265);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
