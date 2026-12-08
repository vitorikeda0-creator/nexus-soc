import fs from 'node:fs';
import path from 'node:path';
import type {
  ConnectionStatus,
  EndpointSummary,
  SystemDiagnosticsApiResponse,
} from '../../src/types/soc.ts';
import {
  loadBffServerConfig,
  loadWazuhIndexerRuntimeConfig,
  loadWazuhRuntimeConfig,
} from '../config/env.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import {
  buildEndpointSummary,
  createUnavailableEndpointSummary,
} from './agentOverviewService.ts';
import {
  INDEXER_ERROR_STATE_MAP,
  MANAGER_ERROR_STATE_MAP,
} from './indexerQueryHelpers.ts';

const versionCache = new Map<string, string | null>();

export function readApplicationVersion(
  cwd: string = process.cwd(),
): string | null {
  const pkgPath = path.resolve(cwd, 'package.json');
  if (versionCache.has(pkgPath)) {
    return versionCache.get(pkgPath) ?? null;
  }
  try {
    if (!fs.existsSync(pkgPath)) {
      versionCache.set(pkgPath, null);
      return null;
    }
    const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      version?: unknown;
    };
    const resolved =
      typeof raw.version === 'string' && raw.version.trim()
        ? raw.version.trim()
        : null;
    versionCache.set(pkgPath, resolved);
    return resolved;
  } catch {
    return null;
  }
}

export interface DiagnosticsEnvProbe {
  backendAddress: string;
  loopbackOnlyBff: boolean;
  globalTlsBypassDisabled: boolean;
  managerUrl: string | null;
  managerTlsConfigured: boolean;
  indexerUrl: string | null;
  indexerPattern: string | null;
  indexerTlsConfigured: boolean;
  indexerPatternRestricted: boolean;
}

export function inspectDiagnosticsEnvironment(
  env: Record<string, string | undefined> = process.env,
  cwd: string = process.cwd(),
): DiagnosticsEnvProbe {
  const globalTlsBypassDisabled = env.NODE_TLS_REJECT_UNAUTHORIZED !== '0';

  let backendAddress = 'http://127.0.0.1:3001';
  let loopbackOnlyBff = true;
  try {
    const bffCfg = loadBffServerConfig(env);
    backendAddress = `http://${bffCfg.host}:${bffCfg.port}`;
    loopbackOnlyBff = true;
  } catch {
    loopbackOnlyBff = false;
  }

  let managerUrl: string | null = (env.WAZUH_API_URL ?? '').trim() || null;
  let managerTlsConfigured = false;
  try {
    const mgrCfg = loadWazuhRuntimeConfig(env, cwd);
    managerUrl = mgrCfg.apiUrl;
    managerTlsConfigured = globalTlsBypassDisabled && Boolean(mgrCfg.caCertPem);
  } catch {
    managerTlsConfigured = false;
  }

  let indexerUrl: string | null = (env.WAZUH_INDEXER_URL ?? '').trim() || null;
  let indexerPattern: string | null =
    (env.WAZUH_INDEXER_INDEX_PATTERN ?? '').trim() || null;
  let indexerTlsConfigured = false;
  let indexerPatternRestricted = false;
  try {
    const idxCfg = loadWazuhIndexerRuntimeConfig(env, cwd);
    indexerUrl = idxCfg.indexerUrl;
    indexerPattern = idxCfg.indexPattern;
    indexerTlsConfigured = globalTlsBypassDisabled && Boolean(idxCfg.caCertPem);
    indexerPatternRestricted = idxCfg.indexPattern.startsWith('wazuh-alerts-');
  } catch {
    indexerTlsConfigured = false;
    indexerPatternRestricted = Boolean(
      indexerPattern && indexerPattern.startsWith('wazuh-alerts-'),
    );
  }

  return {
    backendAddress,
    loopbackOnlyBff,
    globalTlsBypassDisabled,
    managerUrl,
    managerTlsConfigured,
    indexerUrl,
    indexerPattern,
    indexerTlsConfigured,
    indexerPatternRestricted,
  };
}

async function checkManagerDiagnostics(
  managerClient: WazuhApiClient,
  envProbe: DiagnosticsEnvProbe,
  nowMs: () => number,
  checkedAt: string,
): Promise<{
  connection: ConnectionStatus;
  latencyMs: number | null;
  agentSummary: EndpointSummary;
}> {
  const start = nowMs();
  try {
    const summaryRes = await managerClient.getAgentsSummaryStatus();
    const latencyMs = Math.max(0, Math.round(nowMs() - start));
    const agentSummary = buildEndpointSummary(summaryRes);

    return {
      connection: {
        connected: true,
        state: 'connected',
        label: 'Wazuh: Connected',
        detail: `Read-only diagnostic check succeeded (${latencyMs} ms) · ${agentSummary.active ?? 0}/${agentSummary.total ?? 0} agents active`,
        lastChecked: checkedAt,
      },
      latencyMs,
      agentSummary,
    };
  } catch (error) {
    const code: WazuhErrorCode =
      error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
    const mapping = MANAGER_ERROR_STATE_MAP[code];
    const detail =
      error instanceof Error
        ? error.message
        : 'Wazuh Manager diagnostic check failed.';

    return {
      connection: {
        connected: false,
        state: mapping.state,
        label: mapping.label,
        detail: envProbe.managerUrl ? detail : 'Wazuh Manager URL not configured.',
        lastChecked: checkedAt,
      },
      latencyMs: null,
      agentSummary: createUnavailableEndpointSummary(),
    };
  }
}

async function checkIndexerDiagnostics(
  indexerClient: WazuhIndexerSearchClient,
  nowMs: () => number,
  checkedAt: string,
): Promise<{
  connection: ConnectionStatus;
  latencyMs: number | null;
  indexedAlertsTotal: number | null;
}> {
  const start = nowMs();
  try {
    const res = await indexerClient.searchAlerts({
      size: 0,
      track_total_hits: true,
      query: { match_all: {} },
    });
    const latencyMs = Math.max(0, Math.round(nowMs() - start));

    const rawTotal = res.hits?.total;
    const indexedAlertsTotal =
      typeof rawTotal === 'number'
        ? rawTotal
        : typeof rawTotal === 'object' && typeof rawTotal?.value === 'number'
          ? rawTotal.value
          : null;

    return {
      connection: {
        connected: true,
        state: indexedAlertsTotal === 0 ? 'no_data' : 'connected',
        label:
          indexedAlertsTotal === 0 ? 'Indexer: 0 Alerts' : 'Indexer: Connected',
        detail: `Read-only diagnostic query succeeded (${latencyMs} ms)${indexedAlertsTotal !== null
            ? ` · ${indexedAlertsTotal.toLocaleString('en-US')} total indexed alerts`
            : ''
          }`,
        lastChecked: checkedAt,
      },
      latencyMs,
      indexedAlertsTotal,
    };
  } catch (error) {
    const code: WazuhErrorCode =
      error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
    const mapping = INDEXER_ERROR_STATE_MAP[code];
    const detail =
      error instanceof Error
        ? error.message
        : 'Wazuh Indexer diagnostic check failed.';

    return {
      connection: {
        connected: false,
        state: mapping.state,
        label: mapping.label,
        detail,
        lastChecked: checkedAt,
      },
      latencyMs: null,
      indexedAlertsTotal: null,
    };
  }
}

export async function runSystemDiagnostics(
  managerClient: WazuhApiClient,
  indexerClient: WazuhIndexerSearchClient,
  options: {
    now?: () => Date;
    nowMs?: () => number;
    envProbe?: DiagnosticsEnvProbe;
    appVersion?: string | null;
  } = {},
): Promise<SystemDiagnosticsApiResponse> {
  const nowDate = (options.now ?? (() => new Date()))();
  const checkedAt = nowDate.toISOString();
  const nowMs = options.nowMs ?? (() => Date.now());
  const envProbe = options.envProbe ?? inspectDiagnosticsEnvironment();
  const appVersion =
    options.appVersion !== undefined
      ? options.appVersion
      : readApplicationVersion();

  const [managerDiag, indexerDiag] = await Promise.all([
    checkManagerDiagnostics(managerClient, envProbe, nowMs, checkedAt),
    checkIndexerDiagnostics(indexerClient, nowMs, checkedAt),
  ]);

  return {
    checkedAt,
    backend: {
      status: 'online',
      address: envProbe.backendAddress,
      appVersion,
      nodeVersion: process.version,
      lastChecked: checkedAt,
    },
    wazuhManager: {
      connection: managerDiag.connection,
      configuredUrl: envProbe.managerUrl,
      tlsVerification: envProbe.managerTlsConfigured
        ? 'Strict TLS enforced (rejectUnauthorized: true · public cert loaded)'
        : 'Not verified / missing public certificate',
      latencyMs: managerDiag.latencyMs,
      agentSummary: managerDiag.agentSummary,
    },
    wazuhIndexer: {
      connection: indexerDiag.connection,
      configuredUrl: envProbe.indexerUrl,
      indexPattern: envProbe.indexerPattern,
      tlsVerification: envProbe.indexerTlsConfigured
        ? 'Strict TLS enforced (rejectUnauthorized: true · CA cert loaded)'
        : 'Not verified / missing CA certificate',
      latencyMs: indexerDiag.latencyMs,
      indexedAlertsTotal: indexerDiag.indexedAlertsTotal,
    },
    securityChecks: {
      loopbackOnlyBff: envProbe.loopbackOnlyBff,
      globalTlsBypassDisabled: envProbe.globalTlsBypassDisabled,
      managerTlsConfigured: envProbe.managerTlsConfigured,
      indexerTlsConfigured: envProbe.indexerTlsConfigured,
      indexerPatternRestricted: envProbe.indexerPatternRestricted,
      frontendAuthImplemented: false,
    },
  };
}
