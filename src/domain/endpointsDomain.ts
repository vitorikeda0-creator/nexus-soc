import type {
  EndpointOsInfo,
  EndpointSummary,
  InfrastructureNode,
  InfrastructureOperationalStatus,
  MonitoredEndpoint,
  MonitoredEndpointDetail,
  PlannedVlan,
  WazuhAgentConnectionStatus,
  WazuhConfigSyncStatus,
} from '../types/soc.ts';
import {
  EXCLUDED_MANAGER_AGENT_ID,
  cleanOptionalString,
  formatAlertTimestamp,
} from './timeRange.ts';
import type {
  WazuhAgentRawItem,
  WazuhAgentsListResponse,
  WazuhSummaryStatusResponse,
} from './wazuhTypes.ts';

export const VALID_AGENT_ID_REGEX = /^[0-9a-zA-Z_-]{1,16}$/;

/**
 * Official NEXUS SOC academic laboratory host mapping.
 */
export const OFFICIAL_LAB_HOSTS = {
  wazuhServer: {
    name: 'Wazuh Server',
    ip: '192.168.56.40',
  },
  agents: [
    {
      id: '001',
      name: 'NEXUS-WIN01',
      os: 'Windows 10',
      ip: '192.168.56.20',
    },
    {
      id: '002',
      name: 'NEXUS-WS01',
      os: 'Windows Server 2016',
      ip: '192.168.56.10',
    },
    {
      id: '003',
      name: 'NEXUS-WIN02',
      os: 'Windows 10',
      ip: '192.168.56.21',
    },
  ],
} as const;

/**
 * Static asset inventory representing the academic lab environment.
 * Operational status remains 'unverified' until telemetry responds.
 */
export const BASE_LAB_INFRASTRUCTURE_NODES: readonly InfrastructureNode[] = [
  {
    id: 'wazuh-server',
    name: 'Wazuh Server',
    roleOrSubtitle: 'SIEM & Security Manager · Port 55000',
    ipOrHost: '192.168.56.40',
    type: 'wazuh-server',
    status: 'unverified',
    statusLabel: 'Unverified',
  },
  {
    id: 'nexus-ws01',
    name: 'NEXUS-WS01',
    roleOrSubtitle: 'Windows Server · AD / DNS / GPO',
    ipOrHost: 'Windows Server 2016',
    type: 'windows-server',
    status: 'unverified',
    statusLabel: 'Unverified',
  },
  {
    id: 'nexus-win01',
    name: 'NEXUS-WIN01',
    roleOrSubtitle: 'Workstation · Wazuh Agent',
    ipOrHost: 'Windows 10',
    type: 'workstation',
    status: 'unverified',
    statusLabel: 'Unverified',
  },
  {
    id: 'nexus-win02',
    name: 'NEXUS-WIN02',
    roleOrSubtitle: 'Workstation · Wazuh Agent',
    ipOrHost: 'Windows 10',
    type: 'workstation',
    status: 'unverified',
    statusLabel: 'Unverified',
  },
];

/**
 * Static Cisco Packet Tracer VLSM network topology plan.
 * Explicitly modeled as static planning data, not live network monitoring.
 */
export const PLANNED_PACKET_TRACER_VLANS: readonly PlannedVlan[] = [
  {
    id: 'vlan-10',
    vlanLabel: 'VLAN 10',
    name: 'Servers',
    subnet: '192.168.10.0/29',
    iconType: 'servers',
  },
  {
    id: 'vlan-20',
    vlanLabel: 'VLAN 20',
    name: 'Users',
    subnet: '192.168.10.16/28',
    iconType: 'users',
  },
  {
    id: 'vlan-30',
    vlanLabel: 'VLAN 30',
    name: 'Administration',
    subnet: '192.168.10.8/29',
    iconType: 'administration',
  },
];

export function isValidEndpointAgentId(rawAgentId?: string | null): boolean {
  const trimmed = (rawAgentId ?? '').trim();
  return Boolean(
    trimmed &&
      trimmed !== EXCLUDED_MANAGER_AGENT_ID &&
      VALID_AGENT_ID_REGEX.test(trimmed),
  );
}

export function createUnavailableEndpointSummary(): EndpointSummary {
  return {
    total: null,
    active: null,
    disconnected: null,
    synchronized: null,
    syncPercentage: null,
  };
}

export function createUnverifiedInfrastructureNodes(
  statusNote = 'Awaiting verified telemetry from Wazuh API',
): InfrastructureNode[] {
  return BASE_LAB_INFRASTRUCTURE_NODES.map((node) => ({
    ...node,
    status: 'unverified',
    statusLabel: 'Unverified',
    statusNote,
    agentId: null,
    agentStatus: null,
  }));
}

function mapAgentStatusToNodeStatus(status: WazuhAgentConnectionStatus): {
  status: InfrastructureOperationalStatus;
  statusLabel: string;
  statusNote: string;
} {
  switch (status) {
    case 'active':
      return {
        status: 'online',
        statusLabel: 'Active (Agent)',
        statusNote:
          'Agent keep-alive active in Wazuh Manager (subject to detection interval; does not guarantee full OS/service availability)',
      };
    case 'disconnected':
      return {
        status: 'offline',
        statusLabel: 'Disconnected',
        statusNote:
          'Wazuh Manager reports agent disconnected after keep-alive timeout',
      };
    case 'pending':
      return {
        status: 'unverified',
        statusLabel: 'Pending',
        statusNote:
          'Agent registration is pending confirmation in Wazuh Manager',
      };
    case 'never_connected':
      return {
        status: 'unverified',
        statusLabel: 'Never Connected',
        statusNote:
          'Agent is registered in Wazuh Manager but has never connected',
      };
  }
}

export function normalizeConfigSyncStatus(
  rawStatus?: string,
): WazuhConfigSyncStatus {
  const normalized = (rawStatus ?? '').trim().toLowerCase();
  if (normalized === 'synced') {
    return 'synced';
  }
  if (normalized === 'not synced' || normalized === 'not_synced') {
    return 'not synced';
  }
  return 'unknown';
}

export function normalizeEndpointOs(
  rawOs?: WazuhAgentRawItem['os'],
): EndpointOsInfo {
  const name = cleanOptionalString(rawOs?.name);
  const version = cleanOptionalString(rawOs?.version);
  const arch = cleanOptionalString(rawOs?.arch);
  const platform = cleanOptionalString(rawOs?.platform);
  const build = cleanOptionalString(rawOs?.build);
  const uname = cleanOptionalString(rawOs?.uname);

  const displayName = name ?? uname ?? 'Not reported';

  return {
    name,
    version,
    arch,
    platform,
    build,
    displayName,
  };
}

export function normalizeMonitoredEndpoints(
  agentsResponse: WazuhAgentsListResponse,
): MonitoredEndpoint[] {
  return agentsResponse.data.affected_items
    .filter((agent) => agent.id !== EXCLUDED_MANAGER_AGENT_ID)
    .map((agent) => ({
      id: agent.id,
      name: agent.name,
      status: agent.status,
    }));
}

export function buildEndpointSummary(
  summaryResponse: WazuhSummaryStatusResponse,
): EndpointSummary {
  const total = summaryResponse.data.connection.total;
  const active = summaryResponse.data.connection.active;
  const disconnected = summaryResponse.data.connection.disconnected;
  const synchronized = summaryResponse.data.configuration.synced;
  const syncPercentage =
    total > 0
      ? Math.min(100, Math.max(0, Math.round((synchronized / total) * 100)))
      : null;

  return {
    total,
    active,
    disconnected,
    synchronized,
    syncPercentage,
  };
}

export function buildEndpointSummaryFromAgents(
  agents: readonly WazuhAgentRawItem[],
): EndpointSummary {
  const monitored = agents.filter(
    (agent) => agent.id !== EXCLUDED_MANAGER_AGENT_ID,
  );
  const total = monitored.length;
  const active = monitored.filter((a) => a.status === 'active').length;
  const disconnected = monitored.filter(
    (a) => a.status === 'disconnected',
  ).length;
  const synchronized = monitored.filter(
    (a) => normalizeConfigSyncStatus(a.group_config_status) === 'synced',
  ).length;
  const syncPercentage =
    total > 0
      ? Math.min(100, Math.max(0, Math.round((synchronized / total) * 100)))
      : null;

  return {
    total,
    active,
    disconnected,
    synchronized,
    syncPercentage,
  };
}

export function buildInfrastructureNodesFromAgents(
  monitoredEndpoints: MonitoredEndpoint[],
  options: {
    managerStatusLabel?: string;
    managerStatusNote?: string;
  } = {},
): InfrastructureNode[] {
  const endpointsByName = new Map<string, MonitoredEndpoint>();
  for (const endpoint of monitoredEndpoints) {
    endpointsByName.set(endpoint.name.trim().toLowerCase(), endpoint);
  }

  const matchedNames = new Set<string>();

  const mappedBaseNodes: InfrastructureNode[] = BASE_LAB_INFRASTRUCTURE_NODES.map(
    (node) => {
      if (node.type === 'wazuh-server') {
        return {
          ...node,
          status: 'online',
          statusLabel: options.managerStatusLabel ?? 'API Reachable',
          statusNote:
            options.managerStatusNote ??
            'Wazuh REST API (:55000) authenticated over TLS',
          agentId: null,
          agentStatus: null,
        };
      }

      const key = node.name.trim().toLowerCase();
      const matched = endpointsByName.get(key);
      if (!matched) {
        return {
          ...node,
          status: 'unverified',
          statusLabel: 'Unverified',
          statusNote: 'Host not found in Wazuh API /agents response',
          agentId: null,
          agentStatus: null,
        };
      }

      matchedNames.add(key);
      const mapped = mapAgentStatusToNodeStatus(matched.status);
      return {
        ...node,
        status: mapped.status,
        statusLabel: mapped.statusLabel,
        statusNote: mapped.statusNote,
        agentId: matched.id,
        agentStatus: matched.status,
      };
    },
  );

  const extraNodes: InfrastructureNode[] = monitoredEndpoints
    .filter((endpoint) => !matchedNames.has(endpoint.name.trim().toLowerCase()))
    .map((endpoint) => {
      const mapped = mapAgentStatusToNodeStatus(endpoint.status);
      return {
        id: `agent-${endpoint.id}`,
        name: endpoint.name,
        roleOrSubtitle: 'Registered Wazuh Agent',
        ipOrHost: 'Wazuh Agent',
        type: 'workstation',
        status: mapped.status,
        statusLabel: mapped.statusLabel,
        statusNote: mapped.statusNote,
        agentId: endpoint.id,
        agentStatus: endpoint.status,
      };
    });

  return [...mappedBaseNodes, ...extraNodes];
}

export function normalizeMonitoredEndpointDetail(
  raw: WazuhAgentRawItem,
): MonitoredEndpointDetail {
  const rawKeepAlive = cleanOptionalString(raw.lastKeepAlive);
  const validKeepAlive =
    rawKeepAlive &&
    !rawKeepAlive.startsWith('9999') &&
    !rawKeepAlive.startsWith('1970-01-01')
      ? rawKeepAlive
      : null;
  const rawDateAdd = cleanOptionalString(raw.dateAdd);

  const groups = Array.isArray(raw.group)
    ? raw.group
        .map((g) => (typeof g === 'string' ? g.trim() : ''))
        .filter(Boolean)
    : [];

  return {
    id: String(raw.id).trim(),
    name: cleanOptionalString(raw.name) ?? `Agent ${raw.id}`,
    ip: cleanOptionalString(raw.ip),
    registerIp: cleanOptionalString(raw.registerIP),
    status: raw.status,
    groupConfigStatus: normalizeConfigSyncStatus(raw.group_config_status),
    groups,
    version: cleanOptionalString(raw.version),
    lastKeepAlive: validKeepAlive ? formatAlertTimestamp(validKeepAlive) : null,
    rawLastKeepAlive: validKeepAlive,
    dateAdd: rawDateAdd ? formatAlertTimestamp(rawDateAdd) : null,
    rawDateAdd,
    manager: cleanOptionalString(raw.manager),
    nodeName: cleanOptionalString(raw.node_name),
    configSum: cleanOptionalString(raw.configSum),
    mergedSum: cleanOptionalString(raw.mergedSum),
    os: normalizeEndpointOs(raw.os),
  };
}

export function buildEndpointsListFromRaw(
  agents: readonly WazuhAgentRawItem[],
): {
  endpoints: MonitoredEndpointDetail[];
  availableOsList: string[];
} {
  const endpoints = agents
    .filter((agent) => agent.id !== EXCLUDED_MANAGER_AGENT_ID)
    .map(normalizeMonitoredEndpointDetail)
    .sort((a, b) => a.id.localeCompare(b.id));

  const osSet = new Set<string>();
  for (const ep of endpoints) {
    if (ep.os.name) {
      osSet.add(ep.os.name);
    }
  }

  return {
    endpoints,
    availableOsList: Array.from(osSet),
  };
}

