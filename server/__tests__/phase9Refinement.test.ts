import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createBffServer } from '../app.ts';
import { WazuhClient, type HttpTransportFn } from '../clients/wazuhClient.ts';
import type { WazuhRuntimeConfig } from '../config/env.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import {
  buildAlertTrendFromBuckets,
  buildWazuhAlertSearchQuery,
  getOverviewAlertsSnapshot,
} from '../services/alertOverviewService.ts';
import {
  buildPaginatedAlertsSearchQuery,
  getPaginatedAlertsSnapshot,
  sanitizeCsvCell,
} from '../services/alertsModuleService.ts';
import {
  buildEndpointSpecificAlertsQuery,
  validateEndpointAgentId,
} from '../services/endpointsModuleService.ts';
import { buildNetworkAgentAlertsQuery } from '../services/networkModuleService.ts';
import {
  WazuhClientError,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE,
  THREE_ACTIVE_AGENTS_LIST,
  THREE_ACTIVE_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

function createDummyRuntimeConfig(): WazuhRuntimeConfig {
  return {
    apiUrl: 'https://192.168.56.40:55000',
    apiUser: 'nexus_ro',
    apiPassword: 'test-only-placeholder',
    caCertPath: './certs/wazuh-api-ca.pem',
    caCertPem: '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n',
    tlsServername: '192.168.56.40',
    timeoutMs: 5000,
  };
}

test('BFF rejects non-loopback Host/Origin headers and sets security headers', async () => {
  const managerClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return THREE_ACTIVE_AGENTS_LIST;
    },
  };
  const server = createBffServer(() => getOverviewAgentsSnapshot(managerClient));

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;

    // 1. Valid loopback request receives full security headers
    const okRes = await fetch(`http://127.0.0.1:${address.port}/api/health`);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(okRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(
      okRes.headers.get('cross-origin-resource-policy'),
      'same-origin',
    );
    assert.match(okRes.headers.get('content-security-policy') ?? '', /default-src 'none'/);

    // 2. Non-loopback Host header (DNS rebinding) is blocked with 403
    const evilHostStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: address.port,
          path: '/api/health',
          method: 'GET',
          headers: { Host: 'evil.example:3001' },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode ?? 0));
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(evilHostStatus, 403);

    // 3. Non-loopback Origin header is blocked with 403
    const evilOriginStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: address.port,
          path: '/api/health',
          method: 'GET',
          headers: {
            Host: `127.0.0.1:${address.port}`,
            Origin: 'https://attacker.example',
          },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode ?? 0));
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(evilOriginStatus, 403);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

test('WazuhClient deduplicates concurrent JWT authentication calls and unwraps AggregateError', async () => {
  let authCalls = 0;
  const transport: HttpTransportFn = async ({ url, method }) => {
    if (method === 'POST' && url.pathname === '/security/user/authenticate') {
      authCalls += 1;
      await new Promise((r) => setTimeout(r, 20));
      return { statusCode: 200, body: `jwt-concurrent-${authCalls}` };
    }
    if (url.pathname === '/agents/summary/status') {
      return {
        statusCode: 200,
        body: JSON.stringify(THREE_ACTIVE_AGENTS_SUMMARY),
      };
    }
    if (url.pathname === '/agents') {
      return {
        statusCode: 200,
        body: JSON.stringify(THREE_ACTIVE_AGENTS_LIST),
      };
    }
    return { statusCode: 404, body: '{}' };
  };

  const client = new WazuhClient(createDummyRuntimeConfig(), { transport });
  await Promise.all([
    client.getAgentsSummaryStatus(),
    client.getAgentsList(),
    client.getAgentsSummaryStatus(),
  ]);
  assert.equal(authCalls, 1);

  const aggClient = new WazuhClient(createDummyRuntimeConfig(), {
    transport: async () => {
      const e1 = Object.assign(new Error('connect ECONNREFUSED ::1:55000'), {
        code: 'ECONNREFUSED',
      });
      const e2 = Object.assign(
        new Error('connect ECONNREFUSED 192.168.56.40:55000'),
        { code: 'ECONNREFUSED' },
      );
      throw Object.assign(new Error(''), {
        name: 'AggregateError',
        errors: [e1, e2],
      });
    },
  });
  await assert.rejects(
    () => aggClient.getAgentsSummaryStatus(),
    (err: unknown) =>
      err instanceof WazuhClientError &&
      err.code === 'UNREACHABLE' &&
      err.message.includes('ECONNREFUSED'),
  );
});

test('Monitored-agent Indexer queries consistently exclude manager 000 and support rule.level >= 12', () => {
  const now = new Date('2026-11-18T13:27:00.000Z');
  const overviewQuery = JSON.stringify(buildWazuhAlertSearchQuery('24h', now));
  const paginatedQuery = JSON.stringify(
    buildPaginatedAlertsSearchQuery(
      {
        range: '24h',
        severity: 'critical',
        agent: 'NEXUS-WS01',
        search: '',
        page: 1,
        pageSize: 25,
      },
      now,
    ),
  );
  const endpointQuery = JSON.stringify(
    buildEndpointSpecificAlertsQuery('001', '24h', now),
  );
  const networkQuery = JSON.stringify(buildNetworkAgentAlertsQuery('24h', now));

  for (const qJson of [
    overviewQuery,
    paginatedQuery,
    endpointQuery,
    networkQuery,
  ]) {
    assert.match(qJson, /"must_not":\[\{"term":\{"agent\.id":"000"\}\}\]/);
  }

  // Critical severity includes >= 12 without upper bound lte: 15 or OpenSearch `to`
  assert.match(paginatedQuery, /"rule\.level":\{"gte":12\}/);
  assert.doesNotMatch(paginatedQuery, /"lte":15/);
  assert.doesNotMatch(overviewQuery, /"key":"critical","from":12,"to":/);

  // Direct query against manager ID 000 is rejected
  assert.throws(
    () => validateEndpointAgentId('000'),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'INVALID_RESPONSE',
  );
});

test('AlertTrend aligns unaligned timestamps to exact 8/7/30 buckets without dropping events', async () => {
  const unalignedNow = new Date('2026-11-18T13:27:15.000Z');
  const query = buildWazuhAlertSearchQuery('24h', unalignedNow) as {
    aggs: {
      alerts_over_time: {
        date_histogram: { offset?: string; extended_bounds: { min: string; max: string } };
      };
    };
  };
  assert.ok(query.aggs.alerts_over_time.date_histogram.offset);

  const stepMs = 3 * 60 * 60 * 1000;
  const startMs = unalignedNow.getTime() - 24 * 60 * 60 * 1000;
  const simulatedBuckets = Array.from({ length: 8 }, (_, idx) => ({
    key: startMs + idx * stepMs,
    doc_count: idx === 0 ? 10 : idx === 7 ? 20 : 1,
  }));
  // Include an edge millisecond hit at exact endMs
  simulatedBuckets.push({ key: unalignedNow.getTime(), doc_count: 5 });

  const trend = buildAlertTrendFromBuckets(
    simulatedBuckets,
    '24h',
    unalignedNow,
  );
  assert.equal(trend.length, 8);
  const sum = trend.reduce((acc, pt) => acc + (pt.count ?? 0), 0);
  assert.equal(sum, 10 + 6 + 20 + 5);

  // Confirm offline / error removes hardcoded fallback agents cleanly
  const failingClient: WazuhIndexerSearchClient = {
    async searchAlerts() {
      throw new WazuhClientError('UNREACHABLE', 'Indexer down');
    },
  };
  const errAlerts = await getPaginatedAlertsSnapshot(failingClient, {
    range: '24h',
    severity: 'all',
    agent: 'all',
  });
  assert.deepEqual(errAlerts.availableAgents, []);

  const ovSnap = await getOverviewAlertsSnapshot(
    {
      async searchAlerts() {
        return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
      },
    },
    '24h',
    () => new Date('2026-11-17T13:00:00.000Z'),
  );
  assert.equal(ovSnap.alertTrend.length, 8);
});

test('getPaginatedAlertsSnapshot re-queries clamped page when requested page exceeds totalPages and sanitizes CSV control prefixes', async () => {
  const seenOffsets: number[] = [];
  const client: WazuhIndexerSearchClient = {
    async searchAlerts(queryBody) {
      seenOffsets.push(Number(queryBody.from ?? 0));
      if (Number(queryBody.from ?? 0) >= 1200) {
        return {
          ...SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE,
          hits: {
            total: { value: 142, relation: 'eq' },
            hits: [],
          },
        };
      }
      return SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE;
    },
  };

  const result = await getPaginatedAlertsSnapshot(client, {
    range: '24h',
    severity: 'high',
    page: 50,
    pageSize: 25,
  });

  assert.deepEqual(seenOffsets, [1225, 125]);
  assert.equal(result.pagination.page, 6);
  assert.equal(result.pagination.totalPages, 6);
  assert.equal(result.alerts.length, 2);

  assert.equal(sanitizeCsvCell('\u0000=CMD()'), `"'=CMD()"`);
});
