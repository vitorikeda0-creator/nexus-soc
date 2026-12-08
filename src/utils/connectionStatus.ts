import type { ConnectionStatus, WazuhConnectionState } from '../types/soc';

export type ConnectionSourceType = 'manager' | 'indexer';

interface ConnectionPresentation {
  dotClass: string;
  subtitle: string;
}

const MANAGER_PRESENTATION_MAP: Record<
  WazuhConnectionState,
  ConnectionPresentation
> = {
  connected: {
    dotClass: 'bg-emerald-400',
    subtitle: 'Wazuh Manager API active',
  },
  demo: {
    dotClass: 'bg-sky-400',
    subtitle: 'Local deterministic dataset',
  },
  no_data: {
    dotClass: 'bg-amber-400',
    subtitle: 'API connected · No agents found',
  },
  auth_error: {
    dotClass: 'bg-red-400',
    subtitle: 'Check Manager API credentials',
  },
  tls_error: {
    dotClass: 'bg-red-400',
    subtitle: 'Manager TLS certificate error',
  },
  unreachable: {
    dotClass: 'bg-red-400',
    subtitle: 'Wazuh Manager API unreachable',
  },
  invalid_response: {
    dotClass: 'bg-amber-400',
    subtitle: 'Unexpected Manager API payload',
  },
  unconfigured: {
    dotClass: 'bg-zinc-500',
    subtitle: 'Configure WAZUH_API_* in .env',
  },
  bff_unreachable: {
    dotClass: 'bg-zinc-500',
    subtitle: 'Awaiting BFF / Manager integration',
  },
};

const INDEXER_PRESENTATION_MAP: Record<
  WazuhConnectionState,
  ConnectionPresentation
> = {
  connected: {
    dotClass: 'bg-emerald-400',
    subtitle: 'Wazuh Indexer (wazuh-alerts-*) active',
  },
  demo: {
    dotClass: 'bg-sky-400',
    subtitle: '30d Wazuh-schema snapshot',
  },
  no_data: {
    dotClass: 'bg-amber-400',
    subtitle: 'Indexer connected · 0 alerts in range',
  },
  auth_error: {
    dotClass: 'bg-red-400',
    subtitle: 'Check Indexer credentials & permissions',
  },
  tls_error: {
    dotClass: 'bg-red-400',
    subtitle: 'Indexer TLS certificate error',
  },
  unreachable: {
    dotClass: 'bg-red-400',
    subtitle: 'Wazuh Indexer tunnel unreachable',
  },
  invalid_response: {
    dotClass: 'bg-amber-400',
    subtitle: 'Unexpected Indexer search payload',
  },
  unconfigured: {
    dotClass: 'bg-zinc-500',
    subtitle: 'Configure WAZUH_INDEXER_* in .env',
  },
  bff_unreachable: {
    dotClass: 'bg-zinc-500',
    subtitle: 'Awaiting BFF / Indexer integration',
  },
};

export function getConnectionPresentation(
  connection: ConnectionStatus,
  source: ConnectionSourceType = 'manager',
): ConnectionPresentation {
  const map =
    source === 'indexer' ? INDEXER_PRESENTATION_MAP : MANAGER_PRESENTATION_MAP;

  if (connection.state && connection.state in map) {
    return map[connection.state];
  }

  return connection.connected ? map.connected : map.bff_unreachable;
}
