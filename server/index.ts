import path from 'node:path';
import { createBffServer } from './app.ts';
import { WazuhClient } from './clients/wazuhClient.ts';
import { WazuhIndexerClient } from './clients/wazuhIndexerClient.ts';
import {
  getFileSignature,
  loadBffServerConfig,
  loadDotEnvIfPresent,
  loadWazuhIndexerRuntimeConfig,
  loadWazuhRuntimeConfig,
} from './config/env.ts';
import { getOverviewAgentsSnapshot } from './services/agentOverviewService.ts';
import { getOverviewAlertsSnapshot } from './services/alertOverviewService.ts';
import {
  exportFilteredAlertsCsv,
  getPaginatedAlertsSnapshot,
} from './services/alertsModuleService.ts';
import {
  getEndpointAlertsSnapshot,
  getEndpointsModuleSnapshot,
} from './services/endpointsModuleService.ts';
import { getInvestigationEvidenceSnapshot } from './services/investigationsModuleService.ts';
import { getNetworkLiveSnapshot } from './services/networkModuleService.ts';
import { runSystemDiagnostics } from './services/settingsDiagnosticsService.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhIndexerSearchClient,
} from './types/wazuh.ts';

const envFilePath = path.resolve(process.cwd(), '.env');
let sharedLastEnvSignature: string | null = getFileSignature(envFilePath);

function syncDotEnvIfChanged(): boolean {
  const currentEnvSignature = getFileSignature(envFilePath);
  if (currentEnvSignature !== sharedLastEnvSignature) {
    loadDotEnvIfPresent(envFilePath);
    sharedLastEnvSignature = currentEnvSignature;
    return true;
  }
  return false;
}

function createLazyEnvWazuhClient(): WazuhApiClient & { destroy(): void } {
  let lastSeenEnvSignature: string | null = sharedLastEnvSignature;
  let lastCertSignature: string | null = null;
  let cachedClient: WazuhClient | null = null;

  const invalidateCachedClient = () => {
    if (cachedClient) {
      cachedClient.destroy();
      cachedClient = null;
    }
  };

  const getOrCreateClient = (): WazuhClient => {
    syncDotEnvIfChanged();
    if (sharedLastEnvSignature !== lastSeenEnvSignature) {
      lastSeenEnvSignature = sharedLastEnvSignature;
      invalidateCachedClient();
    }

    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      throw new WazuhClientError(
        'TLS_ERROR',
        'Global TLS verification bypass (NODE_TLS_REJECT_UNAUTHORIZED=0) is forbidden.',
      );
    }

    const rawCertPath = (process.env.WAZUH_CA_CERT_PATH ?? '').trim();
    const resolvedCertPath = rawCertPath
      ? path.isAbsolute(rawCertPath)
        ? rawCertPath
        : path.resolve(process.cwd(), rawCertPath)
      : null;
    const currentCertSignature = resolvedCertPath
      ? getFileSignature(resolvedCertPath)
      : null;

    if (currentCertSignature !== lastCertSignature) {
      lastCertSignature = currentCertSignature;
      invalidateCachedClient();
    }

    if (!cachedClient) {
      const runtimeConfig = loadWazuhRuntimeConfig();
      cachedClient = new WazuhClient(runtimeConfig);
    }

    return cachedClient;
  };

  return {
    async getAgentsSummaryStatus() {
      return getOrCreateClient().getAgentsSummaryStatus();
    },
    async getAgentsList() {
      return getOrCreateClient().getAgentsList();
    },
    async getAgentsDetailed() {
      return getOrCreateClient().getAgentsDetailed();
    },
    destroy() {
      invalidateCachedClient();
    },
  };
}

function createLazyEnvWazuhIndexerClient(): WazuhIndexerSearchClient & {
  destroy(): void;
} {
  let lastSeenEnvSignature: string | null = sharedLastEnvSignature;
  let lastCertSignature: string | null = null;
  let cachedClient: WazuhIndexerClient | null = null;

  const invalidateCachedClient = () => {
    if (cachedClient) {
      cachedClient.destroy();
      cachedClient = null;
    }
  };

  const getOrCreateClient = (): WazuhIndexerClient => {
    syncDotEnvIfChanged();
    if (sharedLastEnvSignature !== lastSeenEnvSignature) {
      lastSeenEnvSignature = sharedLastEnvSignature;
      invalidateCachedClient();
    }

    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      throw new WazuhClientError(
        'TLS_ERROR',
        'Global TLS verification bypass (NODE_TLS_REJECT_UNAUTHORIZED=0) is forbidden.',
      );
    }

    const rawCertPath = (process.env.WAZUH_INDEXER_CA_CERT_PATH ?? '').trim();
    const resolvedCertPath = rawCertPath
      ? path.isAbsolute(rawCertPath)
        ? rawCertPath
        : path.resolve(process.cwd(), rawCertPath)
      : null;
    const currentCertSignature = resolvedCertPath
      ? getFileSignature(resolvedCertPath)
      : null;

    if (currentCertSignature !== lastCertSignature) {
      lastCertSignature = currentCertSignature;
      invalidateCachedClient();
    }

    if (!cachedClient) {
      const runtimeConfig = loadWazuhIndexerRuntimeConfig();
      cachedClient = new WazuhIndexerClient(runtimeConfig);
    }

    return cachedClient;
  };

  return {
    async searchAlerts(queryBody: Record<string, unknown>) {
      return getOrCreateClient().searchAlerts(queryBody);
    },
    destroy() {
      invalidateCachedClient();
    },
  };
}

loadDotEnvIfPresent(envFilePath);
sharedLastEnvSignature = getFileSignature(envFilePath);
const serverConfig = loadBffServerConfig();
const wazuhClient = createLazyEnvWazuhClient();
const wazuhIndexerClient = createLazyEnvWazuhIndexerClient();

const server = createBffServer(
  () => getOverviewAgentsSnapshot(wazuhClient),
  (timeRange) => getOverviewAlertsSnapshot(wazuhIndexerClient, timeRange),
  (params) => getPaginatedAlertsSnapshot(wazuhIndexerClient, params),
  (params) => exportFilteredAlertsCsv(wazuhIndexerClient, params),
  () => getEndpointsModuleSnapshot(wazuhClient),
  (agentId, range) =>
    getEndpointAlertsSnapshot(wazuhIndexerClient, agentId, range),
  (range) =>
    getNetworkLiveSnapshot(wazuhClient, wazuhIndexerClient, range),
  (rawRefs) =>
    getInvestigationEvidenceSnapshot(wazuhIndexerClient, rawRefs),
  () => runSystemDiagnostics(wazuhClient, wazuhIndexerClient),
);

server.on('error', (err) => {
  console.error(`[NEXUS BFF] Server error: ${err.message}`);
  process.exitCode = 1;
});

const shutdown = (signal: string) => {
  console.log(`[NEXUS BFF] Received ${signal}, shutting down cleanly...`);
  server.close(() => {
    wazuhClient.destroy();
    wazuhIndexerClient.destroy();
    process.exit(0);
  });
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

server.listen(serverConfig.port, serverConfig.host, () => {
  console.log(
    `[NEXUS BFF] Listening on http://${serverConfig.host}:${serverConfig.port} (loopback only)`,
  );
});
