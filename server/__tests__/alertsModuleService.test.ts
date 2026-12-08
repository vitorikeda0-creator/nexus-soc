import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createBffServer } from '../app.ts';
import { getOverviewAgentsSnapshot } from '../services/agentOverviewService.ts';
import { getOverviewAlertsSnapshot } from '../services/alertOverviewService.ts';
import {
  buildSafeAlertsCsv,
  escapeOpenSearchWildcard,
  exportFilteredAlertsCsv,
  getPaginatedAlertsSnapshot,
  sanitizeCsvCell,
  validateAlertsFilterParams,
} from '../services/alertsModuleService.ts';
import type {
  WazuhApiClient,
  WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE,
  SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE,
  THREE_ACTIVE_AGENTS_LIST,
  THREE_ACTIVE_AGENTS_SUMMARY,
} from './fixtures/wazuhFixtures.ts';

test('validateAlertsFilterParams constrains pagination within OpenSearch 10,000 window and sanitizes inputs', () => {
  const defaults = validateAlertsFilterParams({});
  assert.deepEqual(defaults, {
    range: '24h',
    severity: 'all',
    agent: 'all',
    search: '',
    page: 1,
    pageSize: 25,
  });

  const clamped = validateAlertsFilterParams({
    range: '30d',
    severity: 'HIGH',
    agent: 'NEXUS-WS01;DROP',
    search: '  60602\u0000\u0007  ',
    page: '999',
    pageSize: '25',
  });
  assert.equal(clamped.range, '30d');
  assert.equal(clamped.severity, 'high');
  assert.equal(clamped.agent, 'NEXUS-WS01DROP');
  assert.equal(clamped.search, '60602');
  assert.equal(clamped.pageSize, 25);
  assert.equal(clamped.page, 400); // 400 * 25 = 10,000 max window

  assert.equal(escapeOpenSearchWildcard('admin*test?\\1'), 'admin\\*test\\?\\\\1');
});

test('getPaginatedAlertsSnapshot normalizes hits, Windows Event ID, MITRE, and does not infer missing fields', async () => {
  assert.equal(
    buildSafeAlertsCsv([]),
    '"Timestamp","Severity","Event Description","Rule ID","Source Agent"',
  );

  const client: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE;
    },
  };

  const result = await getPaginatedAlertsSnapshot(client, {
    range: '24h',
    severity: 'high',
    agent: 'all',
    search: 'Windows',
    page: 1,
    pageSize: 25,
  });

  assert.equal(result.indexerConnection.connected, true);
  assert.equal(result.pagination.totalItems, 142);
  assert.equal(result.pagination.totalPages, 6);
  assert.equal(result.pagination.windowCapped, false);
  assert.deepEqual(result.severitySummary, {
    critical: 0,
    high: 142,
    medium: 1026,
    low: 3817,
    deltas: {
      critical: null,
      high: null,
      medium: null,
      low: null,
    },
  });
  assert.equal(result.availableAgents.includes('wazuh-server'), true);

  const first = result.alerts[0];
  assert.equal(first.ruleId, '60602');
  assert.equal(first.ruleLevel, 9);
  assert.equal(first.severity, 'high');
  assert.equal(first.agentName, 'NEXUS-WIN02');
  assert.equal(first.agentId, '003');
  assert.equal(first.agentIp, '192.168.56.21');
  assert.equal(first.windowsEventId, '4107');
  assert.deepEqual(first.mitre, {
    ids: ['T1078'],
    tactics: ['Initial Access', 'Persistence'],
    techniques: ['Valid Accounts'],
  });
  assert.equal(first.metadata.windowsChannel, 'Application');
  assert.equal(first.metadata.windowsProvider, 'Microsoft-Windows-CAPI2');
  assert.equal(first.metadata.decoderName, 'windows_eventchannel');

  // Second hit has no agent.ip, no Windows Event ID, and no MITRE mapping
  const second = result.alerts[1];
  assert.equal(second.ruleId, '503');
  assert.equal(second.severity, 'low');
  assert.equal(second.agentIp, null);
  assert.equal(second.windowsEventId, null);
  assert.equal(second.mitre, null);
});

test('sanitizeCsvCell and buildSafeAlertsCsv neutralize CSV formula injection and export only visible fields', async () => {
  assert.equal(sanitizeCsvCell("=cmd|'/C calc'!A0"), `"'=cmd|'/C calc'!A0"`);
  assert.equal(sanitizeCsvCell('+SUM(1,2)'), `"'+SUM(1,2)"`);
  assert.equal(sanitizeCsvCell('-10+20'), `"'-10+20"`);
  assert.equal(sanitizeCsvCell('@IMPORTXML("http://evil")'), `"'@IMPORTXML(""http://evil"")"`);
  assert.equal(sanitizeCsvCell('Normal "quoted" text\r\nline2'), `"Normal ""quoted"" text line2"`);

  assert.equal(
    buildSafeAlertsCsv([]),
    '"Timestamp","Severity","Event Description","Rule ID","Source Agent"',
  );

  const client: WazuhIndexerSearchClient = {
    async searchAlerts() {
      return SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE;
    },
  };

  const exported = await exportFilteredAlertsCsv(client, {
    range: '24h',
    severity: 'high',
  });

  assert.equal(exported.exportedCount, 2);
  assert.equal(exported.totalMatching, 142);
  assert.equal(exported.limitReached, false);

  const lines = exported.csv.split('\r\n');
  assert.equal(
    lines[0],
    '"Timestamp","Severity","Event Description","Rule ID","Source Agent"',
  );
  assert.equal(
    lines[1],
    '"2026-11-18 11:39:00 UTC","High","Windows application error event.","60602","NEXUS-WIN02"',
  );
});

test('BFF exposes /api/alerts and /api/alerts/export with proper headers and constraints', async () => {
  const managerClient: WazuhApiClient = {
    async getAgentsSummaryStatus() {
      return THREE_ACTIVE_AGENTS_SUMMARY;
    },
    async getAgentsList() {
      return THREE_ACTIVE_AGENTS_LIST;
    },
  };

  const indexerClient: WazuhIndexerSearchClient = {
    async searchAlerts(queryBody) {
      const aggs = queryBody.aggs as Record<string, unknown> | undefined;
      if (aggs && 'scoped_window' in aggs) {
        return SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE;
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
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const alertsRes = await fetch(
      `${baseUrl}/api/alerts?range=24h&severity=high&page=1&pageSize=25`,
    );
    assert.equal(alertsRes.status, 200);
    const alertsPayload = (await alertsRes.json()) as {
      alerts: unknown[];
      pagination: { totalItems: number };
    };
    assert.equal(alertsPayload.alerts.length, 2);
    assert.equal(alertsPayload.pagination.totalItems, 142);

    const csvRes = await fetch(
      `${baseUrl}/api/alerts/export?range=24h&severity=high`,
    );
    assert.equal(csvRes.status, 200);
    assert.match(csvRes.headers.get('content-type') ?? '', /^text\/csv/);
    assert.equal(csvRes.headers.get('x-export-limit'), '1000');
    assert.equal(csvRes.headers.get('x-exported-count'), '2');
    const csvText = await csvRes.text();
    assert.match(csvText, /"Timestamp","Severity","Event Description","Rule ID","Source Agent"/);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
