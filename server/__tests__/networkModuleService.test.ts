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
  getEndpointAlertsSnapshot,
  getEndpointsModuleSnapshot,
} from '../services/endpointsModuleService.ts';
import {
  buildNetworkAgentAlertsQuery,
  getNetworkLiveSnapshot,
} from '../services/networkModuleService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  DETAILED_AGENTS_LIST_FIXTURE,
  NETWORK_PER_AGENT_ALERTS_FIXTURE,
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  THREE_ACTIVE_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

test('getNetworkLiveSnapshot aggregates per-agent alert counts and preserves live endpoint telemetry', async () => {
  const query = buildNetworkAgentAlertsQuery(
    '7d',
    new Date('2026-11-18T12:00:00.000Z'),
  );
  assert.equal(query.size, 0);
  const aggs = query.aggs as Record<string, unknown>;
  assert.ok('by_agent' in aggs);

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
      return NETWORK_PER_AGENT_ALERTS_FIXTURE;
    },
  };

  const snap = await getNetworkLiveSnapshot(managerClient, indexerClient, '7d');

  assert.equal(snap.managerConnection.connected, true);
  assert.equal(snap.indexerConnection.connected, true);
  assert.equal(snap.timeRange, '7d');
  assert.equal(snap.totalAlertsInRange, 1953);
  assert.equal(snap.endpoints.length, 3);

  assert.equal(snap.agentAlertCounts['002'].total, 1375);
  assert.equal(snap.agentAlertCounts['002'].severity.low, 1364);
  assert.equal(snap.agentAlertCounts['003'].total, 284);
  assert.equal(snap.agentAlertCounts['003'].severity.high, 91);
});

test('getNetworkLiveSnapshot handles Manager and Indexer failures independently', async () => {
  const workingManager: WazuhApiClient = {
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

  const failingManager: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      throw new WazuhClientError('UNREACHABLE', 'Manager offline');
    },
    async getAgentsList() {
      throw new WazuhClientError('UNREACHABLE', 'Manager offline');
    },
  };

  const workingIndexer: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return NETWORK_PER_AGENT_ALERTS_FIXTURE;
    },
  };

  const failingIndexer: WazuhIndexerSearchClient = {
    async searchAlerts() {
      throw new WazuhClientError('AUTH_ERROR', 'Indexer auth failed');
    },
  };

  // Manager down, Indexer up
  const caseA = await getNetworkLiveSnapshot(
    failingManager,
    workingIndexer,
    '24h',
  );
  assert.equal(caseA.managerConnection.connected, false);
  assert.equal(caseA.managerConnection.state, 'unreachable');
  assert.equal(caseA.endpoints.length, 0);
  assert.equal(caseA.indexerConnection.connected, true);
  assert.equal(caseA.totalAlertsInRange, 1953);

  // Manager up, Indexer down
  const caseB = await getNetworkLiveSnapshot(
    workingManager,
    failingIndexer,
    '24h',
  );
  assert.equal(caseB.managerConnection.connected, true);
  assert.equal(caseB.endpoints.length, 3);
  assert.equal(caseB.indexerConnection.connected, false);
  assert.equal(caseB.indexerConnection.state, 'auth_error');
  assert.equal(caseB.totalAlertsInRange, null);
  assert.deepEqual(caseB.agentAlertCounts, {});
});

test('BFF exposes /api/network/live synchronized with range query parameter', async () => {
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
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const res = await fetch(`${baseUrl}/api/network/live?range=30d`);
    assert.equal(res.status, 200);
    const payload = (await res.json()) as {
      timeRange: string;
      totalAlertsInRange: number;
      endpoints: unknown[];
      agentAlertCounts: Record<string, { total: number }>;
    };
    assert.equal(payload.timeRange, '30d');
    assert.equal(payload.totalAlertsInRange, 1953);
    assert.equal(payload.endpoints.length, 3);
    assert.equal(payload.agentAlertCounts['001'].total, 294);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
