import {
  buildEndpointSummary,
  buildInfrastructureNodesFromAgents,
  createUnavailableEndpointSummary,
  createUnverifiedInfrastructureNodes,
  normalizeMonitoredEndpoints,
} from '../../src/domain/endpointsDomain.ts';
import type {
  ConnectionStatus,
  OverviewAgentsApiResponse,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhApiClient,
  type WazuhErrorCode,
} from '../types/wazuh.ts';
import { MANAGER_ERROR_STATE_MAP as ERROR_STATE_MAP } from './indexerQueryHelpers.ts';

export {
  buildEndpointSummary,
  buildInfrastructureNodesFromAgents,
  createUnavailableEndpointSummary,
  createUnverifiedInfrastructureNodes,
  normalizeMonitoredEndpoints,
};

export function buildErrorOverviewResponse(
  error: unknown,
  checkedAt: string,
): OverviewAgentsApiResponse {
  const code: WazuhErrorCode =
    error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
  const mapping = ERROR_STATE_MAP[code];
  const detail =
    error instanceof Error
      ? error.message
      : 'Unexpected failure querying Wazuh API.';

  const connection: ConnectionStatus = {
    connected: false,
    state: mapping.state,
    label: mapping.label,
    detail,
    lastChecked: checkedAt,
  };

  return {
    connection,
    endpointSummary: createUnavailableEndpointSummary(),
    infrastructureNodes: createUnverifiedInfrastructureNodes(detail),
    monitoredEndpoints: [],
  };
}

export async function getOverviewAgentsSnapshot(
  client: WazuhApiClient,
  now: () => Date = () => new Date(),
): Promise<OverviewAgentsApiResponse> {
  const checkedAt = now().toISOString();

  try {
    const [summaryResponse, agentsResponse] = await Promise.all([
      client.getAgentsSummaryStatus(),
      client.getAgentsList(),
    ]);

    const monitoredEndpoints = normalizeMonitoredEndpoints(agentsResponse);
    const endpointSummary = buildEndpointSummary(summaryResponse);

    const hasZeroAgents =
      (endpointSummary.total ?? 0) === 0 && monitoredEndpoints.length === 0;

    const connection: ConnectionStatus = hasZeroAgents
      ? {
          connected: true,
          state: 'no_data',
          label: 'Wazuh: No Agent Data',
          detail:
            'Authenticated with Wazuh API, but no registered agents were returned.',
          lastChecked: checkedAt,
        }
      : {
          connected: true,
          state: 'connected',
          label: 'Wazuh: Connected',
          detail:
            'Wazuh REST API (192.168.56.40:55000) authenticated over TLS · Agents reported by Manager',
          lastChecked: checkedAt,
        };

    const infrastructureNodes =
      buildInfrastructureNodesFromAgents(monitoredEndpoints);

    return {
      connection,
      endpointSummary,
      infrastructureNodes,
      monitoredEndpoints,
    };
  } catch (error) {
    return buildErrorOverviewResponse(error, checkedAt);
  }
}
