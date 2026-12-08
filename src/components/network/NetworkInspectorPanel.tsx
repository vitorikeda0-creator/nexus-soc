import React from 'react';
import {
  ArrowRight,
  Database,
  Info,
  Layers,
  Monitor,
  Network,
  Router,
  Server,
  Shield,
} from 'lucide-react';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import {
  PLANNED_TOPOLOGY_NODES,
  PLANNED_VLANS,
  VIRTUAL_LAB_NETWORK_SEGMENT,
  VIRTUAL_LAB_STATIC_NODES,
  type NetworkViewMode,
  type PlannedTopologyNode,
  type PlannedVlanGroupSpec,
  type VirtualLabStaticNode,
} from '../../data/networkTopologies';
import type {
  ConnectionStatus,
  MonitoredEndpointDetail,
  NetworkAgentAlertMetrics,
  SeverityLevel,
  TimeRangeOption,
} from '../../types/soc';
import { formatDisplayTimestamp } from '../../utils/timestampFormatter';

interface NetworkInspectorPanelProps {
  mode: NetworkViewMode;
  selectedId: string;
  timeRange: TimeRangeOption;
  managerConnection: ConnectionStatus;
  indexerConnection: ConnectionStatus;
  endpoints: MonitoredEndpointDetail[];
  agentAlertCounts: Record<string, NetworkAgentAlertMetrics>;
  totalAlertsInRange: number | null;
  onInspectEndpoint?: (agentId: string) => void;
  onViewAgentAlerts?: (agentName: string) => void;
}

const TIME_RANGE_LABELS: Record<TimeRangeOption, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: 'text-red-400',
  high: 'text-amber-400',
  medium: 'text-sky-400',
  low: 'text-emerald-400',
};

interface SpecRowProps {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
  stacked?: boolean;
}

const SpecRow: React.FC<SpecRowProps> = ({
  label,
  value,
  mono = false,
  stacked = false,
}) => {
  if (!value) return null;
  const shouldStack = stacked || value.length > 36;
  if (shouldStack) {
    return (
      <div className="flex flex-col gap-1 py-2 border-b border-[#18231e] last:border-b-0">
        <span className="text-[11px] font-medium text-[#7f8e88]">{label}</span>
        <span
          className={`text-[12px] leading-snug text-[#e3ebe7] [overflow-wrap:break-word] ${mono ? 'font-mono' : 'font-medium'
            }`}
        >
          {value}
        </span>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-3 py-1.5 border-b border-[#18231e] last:border-b-0">
      <span className="text-[11.5px] text-[#7f8e88] shrink-0">{label}</span>
      <span
        className={`text-[12px] text-[#e3ebe7] sm:text-right [overflow-wrap:break-word] ${mono ? 'font-mono' : 'font-medium'
          }`}
      >
        {value}
      </span>
    </div>
  );
};

function findMatchedEndpoint(
  node: VirtualLabStaticNode,
  endpoints: MonitoredEndpointDetail[],
): MonitoredEndpointDetail | undefined {
  if (!node.matchAgentName) return undefined;
  const target = node.matchAgentName.toLowerCase();
  return endpoints.find((ep) => ep.name.toLowerCase() === target);
}

export const NetworkInspectorPanel: React.FC<NetworkInspectorPanelProps> = ({
  mode,
  selectedId,
  timeRange,
  managerConnection,
  indexerConnection,
  endpoints,
  agentAlertCounts,
  totalAlertsInRange,
  onInspectEndpoint,
  onViewAgentAlerts,
}) => {
  const { preferences } = useMonitoringPreferences();

  if (mode === 'planned') {
    const selectedVlan: PlannedVlanGroupSpec | undefined = PLANNED_VLANS.find(
      (v) => v.id === selectedId,
    );
    const selectedNode: PlannedTopologyNode | undefined =
      PLANNED_TOPOLOGY_NODES.find((n) => n.id === selectedId);

    if (selectedVlan) {
      const members = PLANNED_TOPOLOGY_NODES.filter((n) =>
        selectedVlan.memberNodeIds.includes(n.id),
      );
      return (
        <aside
          aria-label="Contextual Network Inspector"
          className="soc-card flex h-full flex-col justify-between p-4 sm:p-5"
        >
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/35 bg-[#10291e] text-emerald-400">
                  <Layers className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-[15px] font-bold text-white leading-tight">
                    {selectedVlan.name}
                  </h3>
                  <p className="font-mono text-[11.5px] text-emerald-400/90">
                    {selectedVlan.networkCidr}
                  </p>
                </div>
              </div>
              <span className="shrink-0 whitespace-nowrap rounded-md border border-[#24382e] bg-[#111c17] px-2.5 py-0.5 text-[10.5px] font-medium text-emerald-300">
                Static Design
              </span>
            </div>

            <p className="text-[12px] leading-relaxed text-[#9aa8a2]">
              {selectedVlan.summary}
            </p>

            <div className="soc-card-inner p-3">
              <SpecRow
                label="VLAN ID"
                value={`VLAN ${selectedVlan.vlanId}`}
                mono
              />
              <SpecRow
                label="Network CIDR"
                value={selectedVlan.networkCidr}
                mono
              />
              <SpecRow
                label="Subnet Mask"
                value={selectedVlan.subnetMask}
                mono
              />
              <SpecRow
                label="Default Gateway"
                value={selectedVlan.gateway}
                mono
              />
            </div>

            <div className="soc-card-inner p-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[#7f8e88]">
                Planned Devices ({members.length})
              </p>
              <div className="mt-2 space-y-2">
                {members.map((m) => (
                  <div
                    key={m.id}
                    className="flex items-center justify-between gap-2 rounded border border-[#1d2a24] bg-[#0e1512] px-2.5 py-1.5"
                  >
                    <span className="text-[12px] font-medium text-[#e3ebe7]">
                      {m.name}
                    </span>
                    <span className="font-mono text-[11px] text-[#98a6a0]">
                      {m.ipAddress}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-4 rounded-lg border border-[#1e2d26] bg-[#0d1411] p-3 text-[11px] text-[#7f8e88]">
            <div className="flex items-start gap-2">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
              <span>
                Static documented Cisco Packet Tracer VLSM design. Router,
                switch, traffic, and latency metrics are not monitored live.
              </span>
            </div>
          </div>
        </aside>
      );
    }

    const node = selectedNode ?? PLANNED_TOPOLOGY_NODES[0];
    return (
      <aside
        aria-label="Contextual Network Inspector"
        className="soc-card flex h-full flex-col justify-between p-4 sm:p-5"
      >
        <div className="space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/35 bg-[#10291e] text-emerald-400">
                {node.kind === 'router' ? (
                  <Router className="h-4 w-4" />
                ) : node.kind === 'switch' ? (
                  <Network className="h-4 w-4" />
                ) : node.kind === 'server' ? (
                  <Server className="h-4 w-4" />
                ) : (
                  <Monitor className="h-4 w-4" />
                )}
              </div>
              <div>
                <h3 className="text-[15px] font-bold text-white leading-tight">
                  {node.name}
                </h3>
                <p className="text-[11.5px] text-[#8a9993]">{node.subtitle}</p>
              </div>
            </div>
            <span className="shrink-0 whitespace-nowrap rounded-md border border-[#24382e] bg-[#111c17] px-2.5 py-0.5 text-[10.5px] font-medium text-emerald-300">
              Static Design
            </span>
          </div>

          <div className="soc-card-inner p-3">
            <SpecRow label="Network Role" value={node.role} stacked />
            <SpecRow label="Documented IP" value={node.ipAddress} mono />
            {node.vlanId !== undefined && (
              <SpecRow
                label="Assigned VLAN"
                value={`VLAN ${node.vlanId} (${node.vlanName})`}
                mono
              />
            )}
            <SpecRow label="Network / CIDR" value={node.networkCidr} mono />
            <SpecRow label="Subnet Mask" value={node.subnetMask} mono />
            <SpecRow label="Default Gateway" value={node.gateway} mono />
            <SpecRow label="Interfaces" value={node.interfaceInfo} mono stacked />
          </div>

          <div className="soc-card-inner p-3">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#7f8e88]">
              Architecture Notes
            </p>
            <ul className="mt-2 space-y-1.5 text-[11.5px] text-[#9aa8a2]">
              {node.notes.map((note) => (
                <li key={note} className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="mt-4 rounded-lg border border-[#1e2d26] bg-[#0d1411] p-3 text-[11px] text-[#7f8e88]">
          <div className="flex items-start gap-2">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <span>
              Static documented Cisco Packet Tracer design. Switch/router
              status, bandwidth, latency, and packet loss are not fabricated.
            </span>
          </div>
        </div>
      </aside>
    );
  }

  // Virtual Lab Mode
  const node =
    VIRTUAL_LAB_STATIC_NODES.find((n) => n.id === selectedId) ??
    VIRTUAL_LAB_STATIC_NODES[0];
  const matchedEndpoint = findMatchedEndpoint(node, endpoints);
  const agentMetrics = matchedEndpoint
    ? agentAlertCounts[matchedEndpoint.id]
    : undefined;

  const isEndpoint =
    node.kind === 'endpoint-server' || node.kind === 'endpoint-workstation';
  const isDemoMode =
    managerConnection.state === 'demo' || indexerConnection.state === 'demo';

  return (
    <aside
      aria-label="Contextual Network Inspector"
      className="soc-card flex h-full flex-col justify-between p-4 sm:p-5"
    >
      <div className="space-y-4">
        {/* Header */}
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/35 bg-[#10291e] text-emerald-400">
              {node.kind === 'dashboard' ? (
                <Shield className="h-4 w-4" />
              ) : node.kind === 'wazuh-indexer' ? (
                <Database className="h-4 w-4" />
              ) : node.kind === 'wazuh-manager' ||
                node.kind === 'endpoint-server' ? (
                <Server className="h-4 w-4" />
              ) : (
                <Monitor className="h-4 w-4" />
              )}
            </div>
            <div>
              <h3 className="text-[15px] font-bold text-white leading-tight">
                {node.name}
              </h3>
              <p className="text-[11.5px] text-[#8a9993]">{node.role}</p>
            </div>
          </div>

          <span className="shrink-0 whitespace-nowrap rounded-md border border-[#233a30] bg-[#102019] px-2.5 py-0.5 text-[10.5px] font-medium text-emerald-300">
            {isDemoMode ? 'Virtual Lab · Demo' : 'Virtual Lab'}
          </span>
        </div>

        <p className="text-[12px] leading-relaxed text-[#9aa8a2]">
          {node.description}
        </p>

        {/* Configured vs Reported IP & Segment */}
        <div className="soc-card-inner p-3">
          <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-[#7f8e88]">
            {isDemoMode
              ? 'Reference Lab Addressing'
              : 'Network Addressing (Configured vs. Reported)'}
          </p>
          {node.kind === 'wazuh-indexer' ? (
            <>
              <SpecRow label="Physical Lab Host" value="192.168.56.40" mono />
              <SpecRow
                label="Original Lab SSH Tunnel"
                value="127.0.0.1:19200 -> 192.168.56.40"
                mono
                stacked
              />
            </>
          ) : (
            <SpecRow label="Configured Lab IP" value={node.configuredIp} mono />
          )}
          {isEndpoint && (
            <SpecRow
              label={isDemoMode ? 'Dataset-Reported IP' : 'Wazuh-Reported IP'}
              value={
                managerConnection.connected
                  ? (matchedEndpoint?.ip ?? 'Not reported by agent')
                  : 'Unavailable (Manager offline)'
              }
              mono
            />
          )}
          <SpecRow label="Network Segment" value={node.networkSegment} />
          <SpecRow label="Subnet Mask" value={node.subnetMask} mono />
          <SpecRow
            label="VirtualBox Host Adapter"
            value={VIRTUAL_LAB_NETWORK_SEGMENT.hostAdapterIp}
            mono
          />
        </div>

        {/* Telemetry / Dataset Block */}
        {node.kind === 'wazuh-manager' && (
          <div className="soc-card-inner p-3">
            <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-emerald-400">
              {isDemoMode
                ? 'Wazuh Manager (Demo Dataset)'
                : 'Wazuh Manager Live State'}
            </p>
            <SpecRow
              label={isDemoMode ? 'Data Source' : 'Connection'}
              value={managerConnection.label}
            />
            {isDemoMode && (
              <SpecRow
                label="Original Lab Endpoint"
                value="https://192.168.56.40:55000 (via BFF)"
                mono
                stacked
              />
            )}
            <SpecRow label="Status Detail" value={managerConnection.detail} stacked />
            <SpecRow
              label={isDemoMode ? 'Simulated Agents' : 'Active Agents'}
              value={
                managerConnection.connected
                  ? `${endpoints.filter((e) => e.status === 'active').length} of ${endpoints.length}`
                  : 'Unavailable'
              }
              mono
            />
            {managerConnection.lastChecked && (
              <SpecRow
                label={isDemoMode ? 'Evaluated At' : 'Last Check'}
                value={formatDisplayTimestamp(
                  managerConnection.lastChecked,
                  preferences,
                )}
                mono
              />
            )}
          </div>
        )}

        {node.kind === 'wazuh-indexer' && (
          <div className="soc-card-inner p-3">
            <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-emerald-400">
              {isDemoMode
                ? 'Wazuh Indexer (Local Dataset)'
                : 'Wazuh Indexer Live State'}
            </p>
            <SpecRow
              label={isDemoMode ? 'Data Source' : 'Connection'}
              value={indexerConnection.label}
            />
            <SpecRow label="Index Pattern" value="wazuh-alerts-*" mono />
            <SpecRow
              label={`Alerts (${TIME_RANGE_LABELS[timeRange]})`}
              value={
                indexerConnection.connected && totalAlertsInRange !== null
                  ? totalAlertsInRange.toLocaleString('en-US')
                  : 'Unavailable'
              }
              mono
            />
            {indexerConnection.lastChecked && (
              <SpecRow
                label={isDemoMode ? 'Evaluated At' : 'Last Check'}
                value={formatDisplayTimestamp(
                  indexerConnection.lastChecked,
                  preferences,
                )}
                mono
              />
            )}
          </div>
        )}

        {node.kind === 'dashboard' && (
          <div className="soc-card-inner p-3">
            <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-emerald-400">
              {isDemoMode
                ? 'Active Mode & Lab Architecture'
                : 'Independent Integration Health'}
            </p>
            <SpecRow
              label={isDemoMode ? 'Active Runtime' : 'Wazuh Manager'}
              value={
                isDemoMode
                  ? 'Demo Mode (In-Browser Dataset)'
                  : managerConnection.label
              }
            />
            <SpecRow
              label={isDemoMode ? 'Original Lab BFF' : 'Wazuh Indexer'}
              value={
                isDemoMode
                  ? '127.0.0.1:3001 (Not active in browser demo)'
                  : indexerConnection.label
              }
              stacked={isDemoMode}
            />
            <SpecRow
              label="Time Window"
              value={TIME_RANGE_LABELS[timeRange]}
            />
            {(managerConnection.lastChecked || indexerConnection.lastChecked) && (
              <SpecRow
                label={isDemoMode ? 'Evaluated At' : 'Last Sync'}
                value={formatDisplayTimestamp(
                  managerConnection.lastChecked ?? indexerConnection.lastChecked,
                  preferences,
                )}
                mono
              />
            )}
          </div>
        )}

        {isEndpoint && (
          <>
            <div className="soc-card-inner p-3">
              <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-emerald-400">
                {isDemoMode
                  ? 'Wazuh Agent (Demo State)'
                  : 'Wazuh Agent Live Status'}
              </p>
              <SpecRow
                label="Agent ID"
                value={
                  matchedEndpoint
                    ? `#${matchedEndpoint.id}`
                    : 'Unavailable'
                }
                mono
              />
              <SpecRow
                label="Connection Status"
                value={
                  managerConnection.connected
                    ? (matchedEndpoint?.status ?? 'Not registered')
                    : 'Unavailable (Manager offline)'
                }
                mono
              />
              <SpecRow
                label="Config Sync"
                value={matchedEndpoint?.groupConfigStatus ?? 'Unavailable'}
                mono
              />
              <SpecRow
                label="Agent Version"
                value={matchedEndpoint?.version ?? 'Unavailable'}
                mono
              />
              <SpecRow
                label="Operating System"
                value={
                  matchedEndpoint?.os.displayName ??
                  node.osExpected ??
                  'Unavailable'
                }
              />
              <SpecRow
                label="Last Keep-Alive"
                value={
                  matchedEndpoint?.rawLastKeepAlive ||
                    matchedEndpoint?.lastKeepAlive
                    ? formatDisplayTimestamp(
                      matchedEndpoint.rawLastKeepAlive ??
                      matchedEndpoint.lastKeepAlive,
                      preferences,
                    )
                    : 'Unavailable'
                }
                mono
              />
            </div>

            <div className="soc-card-inner p-3">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[10.5px] font-semibold uppercase tracking-wider text-emerald-400">
                  Agent Alerts ({TIME_RANGE_LABELS[timeRange]})
                </p>
                {indexerConnection.connected && (
                  <span className="font-mono text-[11px] font-semibold text-white">
                    Total:{' '}
                    {(agentMetrics?.total ?? 0).toLocaleString('en-US')}
                  </span>
                )}
              </div>

              {indexerConnection.connected ? (
                <div className="mt-2.5 grid grid-cols-4 gap-1.5 text-center">
                  {(
                    ['critical', 'high', 'medium', 'low'] as SeverityLevel[]
                  ).map((sev) => {
                    const count = agentMetrics?.severity[sev] ?? 0;
                    return (
                      <div
                        key={sev}
                        className="rounded border border-[#1d2a24] bg-[#0e1512] py-1.5 px-1"
                      >
                        <span className="block text-[10px] capitalize text-[#85948f]">
                          {sev}
                        </span>
                        <span
                          className={`mt-0.5 block font-mono text-[14px] font-bold tabular-nums ${SEVERITY_COLORS[sev]}`}
                        >
                          {count.toLocaleString('en-US')}
                        </span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="mt-2 text-[11.5px] text-[#7f8e88]">
                  Alert counts unavailable ({indexerConnection.label}).
                </p>
              )}
            </div>

            {/* Direct Navigation Actions */}
            <div className="flex flex-col gap-2 sm:flex-row">
              {matchedEndpoint && onInspectEndpoint && (
                <button
                  type="button"
                  onClick={() => onInspectEndpoint(matchedEndpoint.id)}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 py-2 text-[12px] font-medium text-white hover:bg-[#1b4632] transition-colors"
                >
                  <Monitor className="h-3.5 w-3.5 text-emerald-300" />
                  <span>Open in Endpoints</span>
                </button>
              )}
              {onViewAgentAlerts && (
                <button
                  type="button"
                  onClick={() =>
                    onViewAgentAlerts(matchedEndpoint?.name ?? node.name)
                  }
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-[#22342c] bg-[#111a16] px-3 py-2 text-[12px] font-medium text-emerald-300 hover:border-emerald-500/40 hover:bg-[#15221c] transition-colors"
                >
                  <span>View Alerts</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </>
        )}
      </div>

      <div className="mt-4 rounded-lg border border-[#1e2d26] bg-[#0d1411] p-3 text-[11px] text-[#7f8e88]">
        <div className="flex items-start gap-2">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>
            {isDemoMode
              ? 'Reference VirtualBox lab architecture backed by the local deterministic dataset (excludes manager #000). REST API and SSH tunnel paths document the original lab BFF design and are not active browser connections.'
              : 'Live status reflects monitored Wazuh agents (excludes manager #000) and Indexer alert counts only. Network latency, throughput, and packet loss are not measured.'}
          </span>
        </div>
      </div>
    </aside>
  );
};
