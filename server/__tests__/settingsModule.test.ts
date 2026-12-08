import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import {
  INVESTIGATION_STORAGE_KEY,
  createInvestigationRecord,
  loadInvestigationsFromStorage,
  type StorageLike,
} from '../../src/utils/investigationStorage.ts';
import {
  DEFAULT_MONITORING_PREFERENCES,
  SETTINGS_SCHEMA_VERSION,
  SETTINGS_STORAGE_KEY,
  loadMonitoringPreferences,
  restoreDefaultMonitoringPreferences,
  saveMonitoringPreferences,
} from '../../src/utils/settingsStorage.ts';
import {
  formatDisplayTimestamp,
  formatTrendBucketLabel,
} from '../../src/utils/timestampFormatter.ts';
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
import { getInvestigationEvidenceSnapshot } from '../services/investigationsModuleService.ts';
import { getNetworkLiveSnapshot } from '../services/networkModuleService.ts';
import {
  readApplicationVersion,
  runSystemDiagnostics,
} from '../services/settingsDiagnosticsService.ts';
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

test('runSystemDiagnostics reports independent Manager and Indexer health without exposing secrets', async () => {
  let tick = 1000;
  const managerClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      tick += 18;
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return DETAILED_AGENTS_LIST_FIXTURE;
    },
  };

  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts() {
      tick += 27;
      return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
    },
  };

  const diag = await runSystemDiagnostics(managerClient, indexerClient, {
    now: () => new Date('2026-11-18T12:00:00.000Z'),
    nowMs: () => tick,
    appVersion: readApplicationVersion(),
    envProbe: {
      backendAddress: 'http://127.0.0.1:3001',
      loopbackOnlyBff: true,
      globalTlsBypassDisabled: true,
      managerUrl: 'https://192.168.56.40:55000',
      managerTlsConfigured: true,
      indexerUrl: 'https://127.0.0.1:19200',
      indexerPattern: 'wazuh-alerts-*',
      indexerTlsConfigured: true,
      indexerPatternRestricted: true,
    },
  });

  assert.equal(diag.backend.status, 'online');
  assert.equal(diag.backend.appVersion, '0.1.0');
  assert.equal(diag.wazuhManager.connection.connected, true);
  assert.equal(diag.wazuhManager.agentSummary.active, 3);
  assert.equal(diag.wazuhIndexer.connection.connected, true);
  assert.equal(diag.wazuhIndexer.indexedAlertsTotal, 4265);
  assert.equal(diag.securityChecks.loopbackOnlyBff, true);
  assert.equal(diag.securityChecks.globalTlsBypassDisabled, true);
  assert.equal(diag.securityChecks.frontendAuthImplemented, false);

  // Manager down while Indexer remains up
  const failingManager: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      throw new WazuhClientError('TLS_ERROR', 'TLS verification failed');
    },
    async getAgentsList() {
      throw new WazuhClientError('TLS_ERROR', 'TLS verification failed');
    },
  };
  const partialDiag = await runSystemDiagnostics(failingManager, indexerClient, {
    envProbe: {
      backendAddress: 'http://127.0.0.1:3001',
      loopbackOnlyBff: true,
      globalTlsBypassDisabled: true,
      managerUrl: 'https://192.168.56.40:55000',
      managerTlsConfigured: false,
      indexerUrl: 'https://127.0.0.1:19200',
      indexerPattern: 'wazuh-alerts-*',
      indexerTlsConfigured: true,
      indexerPatternRestricted: true,
    },
  });
  assert.equal(partialDiag.wazuhManager.connection.connected, false);
  assert.equal(partialDiag.wazuhManager.connection.state, 'tls_error');
  assert.equal(partialDiag.wazuhManager.latencyMs, null);
  assert.equal(partialDiag.wazuhIndexer.connection.connected, true);
});

test('versioned monitoring preferences persist cleanly and Restore Defaults preserves investigations', () => {
  const storage = createMemoryStorage();

  // Create an investigation first
  createInvestigationRecord(
    {
      title: 'Preserve me on settings reset',
      description: 'Must remain intact',
      priority: 'high',
    },
    storage,
  );
  assert.equal(loadInvestigationsFromStorage(storage).length, 1);

  // New preferences default to America/Sao_Paulo and DD/MM/YYYY HH:mm:ss
  assert.equal(DEFAULT_MONITORING_PREFERENCES.timezoneMode, 'America/Sao_Paulo');
  assert.equal(DEFAULT_MONITORING_PREFERENCES.timestampFormat, 'locale-short');
  assert.deepEqual(
    loadMonitoringPreferences(storage),
    DEFAULT_MONITORING_PREFERENCES,
  );

  // Corrupted settings safely fall back to defaults
  storage.setItem(SETTINGS_STORAGE_KEY, '{corrupt');
  assert.deepEqual(
    loadMonitoringPreferences(storage),
    DEFAULT_MONITORING_PREFERENCES,
  );

  // Preserve an explicit user selection (e.g. 'utc')
  const savedUtc = saveMonitoringPreferences(
    {
      autoRefreshEnabled: true,
      refreshIntervalSeconds: 60,
      defaultTimeRange: '7d',
      timestampFormat: 'locale-short',
      timezoneMode: 'utc',
    },
    storage,
  );
  assert.equal(savedUtc.autoRefreshEnabled, true);
  assert.equal(savedUtc.refreshIntervalSeconds, 60);
  assert.equal(savedUtc.defaultTimeRange, '7d');
  assert.equal(savedUtc.timezoneMode, 'utc');
  assert.equal(loadMonitoringPreferences(storage).timezoneMode, 'utc');

  // Legacy 'local' setting migrates safely to America/Sao_Paulo
  storage.setItem(
    SETTINGS_STORAGE_KEY,
    JSON.stringify({
      schemaVersion: SETTINGS_SCHEMA_VERSION,
      updatedAt: '2026-11-23T12:00:00.000Z',
      preferences: {
        autoRefreshEnabled: false,
        refreshIntervalSeconds: 30,
        defaultTimeRange: '24h',
        timestampFormat: 'locale-short',
        timezoneMode: 'local',
      },
    }),
  );
  assert.equal(
    loadMonitoringPreferences(storage).timezoneMode,
    'America/Sao_Paulo',
  );

  const rawEnvelope = JSON.parse(
    storage.getItem(SETTINGS_STORAGE_KEY) ?? '{}',
  ) as { schemaVersion: number };
  assert.equal(rawEnvelope.schemaVersion, SETTINGS_SCHEMA_VERSION);

  // Restore Defaults resets preferences ONLY, preserving investigations
  const restored = restoreDefaultMonitoringPreferences(storage);
  assert.deepEqual(restored, DEFAULT_MONITORING_PREFERENCES);
  assert.equal(loadInvestigationsFromStorage(storage).length, 1);
  assert.ok(storage.getItem(INVESTIGATION_STORAGE_KEY));
});

test('formatDisplayTimestamp honors America/Sao_Paulo and UTC formats safely without double conversion', () => {
  const isoSample = '2026-11-23T14:23:48.963+00:00';
  const spaceUtcSample = '2026-11-23 14:23:48 UTC';

  // Exact prompt validation: 2026-11-23T14:23:48.963+00:00 -> 23/11/2026 11:23:48 (Brasilia)
  const spDisplay = formatDisplayTimestamp(isoSample, {
    timestampFormat: 'locale-short',
    timezoneMode: 'America/Sao_Paulo',
  });
  assert.equal(spDisplay, '23/11/2026 11:23:48');
  assert.equal(spDisplay.includes('UTC'), false);

  // Exact prompt validation: 2026-11-23T14:23:48.963+00:00 -> 23/11/2026 14:23:48 (UTC)
  assert.equal(
    formatDisplayTimestamp(isoSample, {
      timestampFormat: 'locale-short',
      timezoneMode: 'utc',
    }),
    '23/11/2026 14:23:48',
  );

  // Space-formatted UTC timestamps from BFF convert cleanly too
  assert.equal(
    formatDisplayTimestamp(spaceUtcSample, {
      timestampFormat: 'locale-short',
      timezoneMode: 'America/Sao_Paulo',
    }),
    '23/11/2026 11:23:48',
  );

  // ISO-24h never emits UTC in Brasilia mode
  const iso24Sp = formatDisplayTimestamp(isoSample, {
    timestampFormat: 'iso-24h',
    timezoneMode: 'America/Sao_Paulo',
  });
  assert.equal(iso24Sp, '2026-11-23 11:23:48 BRT');
  assert.equal(iso24Sp.includes('UTC'), false);

  assert.equal(
    formatDisplayTimestamp(isoSample, {
      timestampFormat: 'iso-24h',
      timezoneMode: 'utc',
    }),
    '2026-11-23 14:23:48 UTC',
  );

  // ISO-8601 preserves timezone offset accurately
  assert.equal(
    formatDisplayTimestamp(isoSample, {
      timestampFormat: 'iso-8601',
      timezoneMode: 'America/Sao_Paulo',
    }),
    '2026-11-23T11:23:48-03:00',
  );
  assert.equal(
    formatDisplayTimestamp(isoSample, {
      timestampFormat: 'iso-8601',
      timezoneMode: 'utc',
    }),
    '2026-11-23T14:23:48Z',
  );

  // Idempotency: calling formatDisplayTimestamp on already-formatted strings does not shift again
  assert.equal(
    formatDisplayTimestamp(spDisplay, {
      timestampFormat: 'locale-short',
      timezoneMode: 'America/Sao_Paulo',
    }),
    '23/11/2026 11:23:48',
  );
  assert.equal(
    formatDisplayTimestamp(iso24Sp, {
      timestampFormat: 'iso-24h',
      timezoneMode: 'America/Sao_Paulo',
    }),
    '2026-11-23 11:23:48 BRT',
  );

  // Missing or malformed inputs never output Invalid Date
  for (const badInput of [
    null,
    undefined,
    '',
    '—',
    'not-a-timestamp',
    'Invalid Date',
    '2026-99-99T99:99:99Z',
  ]) {
    const out = formatDisplayTimestamp(badInput, {
      timestampFormat: 'locale-short',
      timezoneMode: 'America/Sao_Paulo',
    });
    assert.equal(out, '—');
    assert.equal(/invalid date/i.test(out), false);
  }

  // Trend hour bucket formatting
  assert.equal(formatTrendBucketLabel('14h', 'America/Sao_Paulo'), '11h');
  assert.equal(formatTrendBucketLabel('14h', 'utc'), '14h');
  assert.equal(formatTrendBucketLabel('23/11', 'America/Sao_Paulo'), '23/11');
});

test('BFF exposes /api/settings/diagnostics without credentials or tokens', async () => {
  const managerClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return DETAILED_AGENTS_LIST_FIXTURE;
    },
  };

  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts(queryBody) {
      const aggs = queryBody.aggs as Record<string, unknown> | undefined;
      if (aggs && 'by_agent' in aggs) {
        return NETWORK_PER_AGENT_ALERTS_FIXTURE;
      }
      if (!aggs && queryBody.size === 0) {
        return SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE;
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
    () => runSystemDiagnostics(managerClient, indexerClient),
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const res = await fetch(`${baseUrl}/api/settings/diagnostics`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const bodyText = await res.text();
    assert.equal(bodyText.includes('PASSWORD'), false);
    assert.equal(bodyText.includes('Authorization'), false);

    const payload = JSON.parse(bodyText) as {
      backend: { status: string; appVersion: string };
      wazuhManager: { connection: { connected: boolean } };
      wazuhIndexer: { connection: { connected: boolean }; indexedAlertsTotal: number };
    };
    assert.equal(payload.backend.status, 'online');
    assert.equal(payload.backend.appVersion, '0.1.0');
    assert.equal(payload.wazuhManager.connection.connected, true);
    assert.equal(payload.wazuhIndexer.connection.connected, true);
    assert.equal(payload.wazuhIndexer.indexedAlertsTotal, 4265);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
