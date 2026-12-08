import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { PeerCertificate } from 'node:tls';
import { createBffServer } from '../app.ts';
import {
  WazuhClient,
  verifyWazuhServerIdentity,
  type HttpTransportFn,
} from '../clients/wazuhClient.ts';
import {
  assertNoPrivateKeyFile,
  loadBffServerConfig,
  loadDotEnvIfPresent,
  loadWazuhRuntimeConfig,
  parseDotEnvContent,
  type WazuhRuntimeConfig,
} from '../config/env.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
} from '../types/wazuh.ts';
import {
  PARTIAL_DISCONNECTED_AGENTS_LIST,
  PARTIAL_DISCONNECTED_SUMMARY,
  THREE_ACTIVE_AGENTS_LIST,
  THREE_ACTIVE_AGENTS_SUMMARY,
  ZERO_AGENTS_LIST,
  ZERO_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

function createDummyRuntimeConfig(
  overrides: Partial<WazuhRuntimeConfig> = {},
): WazuhRuntimeConfig {
  return {
    apiUrl: 'https://192.168.56.40:55000',
    apiUser: 'nexus_ro',
    apiPassword: 'test-only-placeholder',
    caCertPath: './certs/wazuh-api-ca.pem',
    caCertPem: '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n',
    tlsServername: '192.168.56.40',
    timeoutMs: 5000,
    ...overrides,
  };
}

test('maps three active lab agents and filters manager id 000', async () => {
  const client: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return THREE_ACTIVE_AGENTS_LIST;
    },
  };

  const snapshot = await getOverviewAgentsSnapshot(
    client,
    () => new Date('2026-11-17T12:00:00.000Z'),
  );

  assert.equal(snapshot.connection.connected, true);
  assert.equal(snapshot.connection.state, 'connected');
  assert.equal(snapshot.connection.label, 'Wazuh: Connected');
  assert.equal(snapshot.connection.lastChecked, '2026-11-17T12:00:00.000Z');

  assert.deepEqual(snapshot.endpointSummary, {
    total: 3,
    active: 3,
    disconnected: 0,
    synchronized: 3,
    syncPercentage: 100,
  });

  assert.equal(snapshot.monitoredEndpoints.length, 3);
  assert.equal(
    snapshot.monitoredEndpoints.some((item) => item.id === '000'),
    false,
  );

  const serverNode = snapshot.infrastructureNodes.find(
    (node) => node.id === 'wazuh-server',
  );
  assert.equal(serverNode?.status, 'online');
  assert.equal(serverNode?.statusLabel, 'API Reachable');

  const win01 = snapshot.infrastructureNodes.find(
    (node) => node.name === 'NEXUS-WIN01',
  );
  assert.equal(win01?.agentId, '001');
  assert.equal(win01?.status, 'online');

  const ws01 = snapshot.infrastructureNodes.find(
    (node) => node.name === 'NEXUS-WS01',
  );
  assert.equal(ws01?.agentId, '002');
  assert.equal(ws01?.status, 'online');
  assert.equal(ws01?.statusLabel, 'Active (Agent)');
  assert.match(ws01?.statusNote ?? '', /does not guarantee full OS/i);

  const win02 = snapshot.infrastructureNodes.find(
    (node) => node.name === 'NEXUS-WIN02',
  );
  assert.equal(win02?.agentId, '003');
  assert.equal(win02?.status, 'online');
});

test('maps disconnected agent and partial configuration sync percentage', async () => {
  const client: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return PARTIAL_DISCONNECTED_SUMMARY;
    },
    async getAgentsList() {
      return PARTIAL_DISCONNECTED_AGENTS_LIST;
    },
  };

  const snapshot = await getOverviewAgentsSnapshot(client);

  assert.deepEqual(snapshot.endpointSummary, {
    total: 3,
    active: 2,
    disconnected: 1,
    synchronized: 2,
    syncPercentage: 67,
  });

  const win02 = snapshot.infrastructureNodes.find(
    (node) => node.name === 'NEXUS-WIN02',
  );
  assert.equal(win02?.status, 'offline');
  assert.equal(win02?.statusLabel, 'Disconnected');
  assert.equal(win02?.agentStatus, 'disconnected');
});

test('handles zero registered agents as no_data without fabricating metrics', async () => {
  const client: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return ZERO_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return ZERO_AGENTS_LIST;
    },
  };

  const snapshot = await getOverviewAgentsSnapshot(client);

  assert.equal(snapshot.connection.connected, true);
  assert.equal(snapshot.connection.state, 'no_data');
  assert.equal(snapshot.connection.label, 'Wazuh: No Agent Data');
  assert.deepEqual(snapshot.endpointSummary, {
    total: 0,
    active: 0,
    disconnected: 0,
    synchronized: 0,
    syncPercentage: null,
  });
  assert.equal(snapshot.monitoredEndpoints.length, 0);

  const ws01 = snapshot.infrastructureNodes.find(
    (node) => node.name === 'NEXUS-WS01',
  );
  assert.equal(ws01?.status, 'unverified');
});

test('differentiates unconfigured, auth_error, tls_error, unreachable, and invalid_response safely', async () => {
  const cases: {
    code: WazuhErrorCode;
    expectedState: string;
    expectedLabel: string;
  }[] = [
      {
        code: 'UNCONFIGURED',
        expectedState: 'unconfigured',
        expectedLabel: 'Wazuh: Unconfigured',
      },
      {
        code: 'AUTH_ERROR',
        expectedState: 'auth_error',
        expectedLabel: 'Wazuh: Auth Failed',
      },
      {
        code: 'TLS_ERROR',
        expectedState: 'tls_error',
        expectedLabel: 'Wazuh: TLS Error',
      },
      {
        code: 'UNREACHABLE',
        expectedState: 'unreachable',
        expectedLabel: 'Wazuh: Unreachable',
      },
      {
        code: 'INVALID_RESPONSE',
        expectedState: 'invalid_response',
        expectedLabel: 'Wazuh: Invalid Response',
      },
    ];

  for (const testCase of cases) {
    const failingClient: WazuhApiClient = {
      async getAgentsSummaryStatus() {
        throw new WazuhClientError(testCase.code, `${testCase.code} detail`);
      },
      async getAgentsList() {
        throw new WazuhClientError(testCase.code, `${testCase.code} detail`);
      },
    };

    const snapshot = await getOverviewAgentsSnapshot(failingClient);
    assert.equal(snapshot.connection.connected, false);
    assert.equal(snapshot.connection.state, testCase.expectedState);
    assert.equal(snapshot.connection.label, testCase.expectedLabel);
    assert.deepEqual(snapshot.endpointSummary, {
      total: null,
      active: null,
      disconnected: null,
      synchronized: null,
      syncPercentage: null,
    });
    assert.equal(snapshot.monitoredEndpoints.length, 0);
    assert.equal(
      snapshot.infrastructureNodes.every(
        (node) => node.status === 'unverified',
      ),
      true,
    );
  }
});

test('WazuhClient caches JWT in memory and re-authenticates once on 401', async () => {
  let currentTime = 1_000_000;
  let authCount = 0;
  let forceNextSummary401 = false;

  const transport: HttpTransportFn = async ({ url, method, headers }) => {
    if (method === 'POST' && url.pathname === '/security/user/authenticate') {
      authCount += 1;
      assert.match(headers.Authorization ?? '', /^Basic /);
      return { statusCode: 200, body: `jwt-token-${authCount}` };
    }

    if (forceNextSummary401 && url.pathname === '/agents/summary/status') {
      forceNextSummary401 = false;
      return { statusCode: 401, body: '{"title":"Unauthorized"}' };
    }

    if (url.pathname === '/agents/summary/status') {
      assert.equal(headers.Authorization, `Bearer jwt-token-${authCount}`);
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

  const client = new WazuhClient(createDummyRuntimeConfig(), {
    transport,
    now: () => currentTime,
  });

  await client.getAgentsSummaryStatus();
  await client.getAgentsList();
  assert.equal(authCount, 1);

  currentTime += 60_000;
  await client.getAgentsSummaryStatus();
  assert.equal(authCount, 1);

  forceNextSummary401 = true;
  await client.getAgentsSummaryStatus();
  assert.equal(authCount, 2);
});

test('WazuhClient classifies transport TLS, unreachable, and 401/403 errors properly', async () => {
  const tlsTransport: HttpTransportFn = async () => {
    const err = new Error('self-signed certificate') as Error & { code?: string };
    err.code = 'DEPTH_ZERO_SELF_SIGNED_CERT';
    throw err;
  };
  const tlsClient = new WazuhClient(createDummyRuntimeConfig(), {
    transport: tlsTransport,
  });
  await assert.rejects(
    () => tlsClient.getAgentsSummaryStatus(),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'TLS_ERROR',
  );

  const networkTransport: HttpTransportFn = async () => {
    const err = new Error('connect ECONNREFUSED 192.168.56.40:55000') as Error & {
      code?: string;
    };
    err.code = 'ECONNREFUSED';
    throw err;
  };
  const networkClient = new WazuhClient(createDummyRuntimeConfig(), {
    transport: networkTransport,
  });
  await assert.rejects(
    () => networkClient.getAgentsSummaryStatus(),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNREACHABLE',
  );

  const authFailTransport: HttpTransportFn = async () => ({
    statusCode: 401,
    body: '{"detail":"Invalid credentials"}',
  });
  const authClient = new WazuhClient(createDummyRuntimeConfig(), {
    transport: authFailTransport,
  });
  await assert.rejects(
    () => authClient.getAgentsSummaryStatus(),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'AUTH_ERROR',
  );
});

test('security config rejects global TLS bypass, 0.0.0.0 bind, missing vars, and private keys', () => {
  assert.throws(
    () =>
      loadWazuhRuntimeConfig({
        NODE_TLS_REJECT_UNAUTHORIZED: '0',
      }),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'TLS_ERROR',
  );

  assert.throws(
    () =>
      loadBffServerConfig({
        BFF_HOST: '0.0.0.0',
        BFF_PORT: '3001',
      }),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNCONFIGURED',
  );

  assert.throws(
    () => loadWazuhRuntimeConfig({}),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'UNCONFIGURED',
  );

  assert.throws(
    () =>
      assertNoPrivateKeyFile(
        './certs/server.key',
        '-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----',
      ),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'TLS_ERROR',
  );

  assert.throws(
    () =>
      assertNoPrivateKeyFile(
        './certs/combined.pem',
        '-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----',
      ),
    (err: unknown) =>
      err instanceof WazuhClientError && err.code === 'TLS_ERROR',
  );
});

test('verifyWazuhServerIdentity enforces SHA-256 pinning, leaf pinning, and explicit CN verification', () => {
  const fakeCert = {
    subject: { CN: 'wazuh.com' },
    fingerprint256: 'AA:BB:CC:DD',
  } as unknown as PeerCertificate;

  const altNameErr = new Error('Hostname/IP does not match certificate');

  // Rejects when SHA-256 fingerprint mismatches
  const badPin = verifyWazuhServerIdentity('192.168.56.40', fakeCert, {
    expectedCertCn: 'wazuh.com',
    expectedCertSha256: '11:22:33:44',
    checkDefaultIdentity: () => altNameErr,
  });
  assert.ok(badPin instanceof Error);

  // Rejects when explicit CN mismatches even if standard identity check passed
  const badCn = verifyWazuhServerIdentity('localhost', fakeCert, {
    expectedCertCn: 'wrong.host',
    checkDefaultIdentity: () => undefined,
  });
  assert.ok(badCn instanceof Error);

  // Rejects when IP SAN fails and no pinning/CN is configured
  const noPinFallback = verifyWazuhServerIdentity('192.168.56.40', fakeCert, {
    checkDefaultIdentity: () => altNameErr,
  });
  assert.equal(noPinFallback, altNameErr);

  // Rejects when leaf fingerprint mismatches
  const badLeafPin = verifyWazuhServerIdentity('192.168.56.40', fakeCert, {
    trustedLeafFingerprint256: 'FF:EE:DD:CC',
    checkDefaultIdentity: () => altNameErr,
  });
  assert.equal(badLeafPin, altNameErr);

  // Accepts when trusted leaf certificate fingerprint matches directly
  const validLeafPin = verifyWazuhServerIdentity('192.168.56.40', fakeCert, {
    trustedLeafFingerprint256: 'aa:bb:cc:dd',
    checkDefaultIdentity: () => altNameErr,
  });
  assert.equal(validLeafPin, undefined);

  // Accepts when chain passes, fingerprint matches, and explicit CN matches
  const validPinAndCn = verifyWazuhServerIdentity('192.168.56.40', fakeCert, {
    expectedCertCn: 'wazuh.com',
    expectedCertSha256: 'AA:BB:CC:DD',
    checkDefaultIdentity: () => altNameErr,
  });
  assert.equal(validPinAndCn, undefined);
});

test('loadDotEnvIfPresent parses .env files and updates env on reload', () => {
  const parsed = parseDotEnvContent(
    '# comment\nWAZUH_API_USER=nexus_ro\nWAZUH_API_PASSWORD="p@ss#1"\nEMPTY_VAL=\n',
  );
  assert.deepEqual(parsed, {
    WAZUH_API_USER: 'nexus_ro',
    WAZUH_API_PASSWORD: 'p@ss#1',
    EMPTY_VAL: '',
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-env-test-'));
  const envPath = path.join(tmpDir, '.env');
  const mockEnv: Record<string, string | undefined> = {};

  try {
    assert.equal(loadDotEnvIfPresent(envPath, mockEnv), null);

    fs.writeFileSync(envPath, 'WAZUH_API_USER=first_user\n', 'utf8');
    const sig1 = loadDotEnvIfPresent(envPath, mockEnv);
    assert.ok(sig1 !== null);
    assert.equal(mockEnv.WAZUH_API_USER, 'first_user');

    fs.writeFileSync(envPath, 'WAZUH_API_USER=updated_user\n', 'utf8');
    const sig2 = loadDotEnvIfPresent(envPath, mockEnv);
    assert.ok(sig2 !== null);
    assert.equal(mockEnv.WAZUH_API_USER, 'updated_user');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('BFF HTTP server serves /api/health and /api/overview/agents without leaking secrets', async () => {
  const client: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return THREE_ACTIVE_AGENTS_LIST;
    },
  };

  const server = createBffServer(() => getOverviewAgentsSnapshot(client));

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('cache-control'), 'no-store');
    assert.equal(
      healthRes.headers.get('x-content-type-options'),
      'nosniff',
    );
    const healthJson = (await healthRes.json()) as {
      connected: boolean;
      state: string;
    };
    assert.equal(healthJson.connected, true);
    assert.equal(healthJson.state, 'connected');

    const overviewRes = await fetch(`${baseUrl}/api/overview/agents`);
    assert.equal(overviewRes.status, 200);
    const overviewText = await overviewRes.text();
    assert.equal(overviewText.includes('Authorization'), false);
    assert.equal(overviewText.includes('jwt-token'), false);

    const overviewJson = JSON.parse(overviewText) as {
      endpointSummary: { total: number };
      monitoredEndpoints: unknown[];
    };
    assert.equal(overviewJson.endpointSummary.total, 3);
    assert.equal(overviewJson.monitoredEndpoints.length, 3);

    const methodNotAllowedRes = await fetch(`${baseUrl}/api/overview/agents`, {
      method: 'POST',
    });
    assert.equal(methodNotAllowedRes.status, 405);

    const notFoundRes = await fetch(`${baseUrl}/api/unknown`);
    assert.equal(notFoundRes.status, 404);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
