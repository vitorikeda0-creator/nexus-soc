export type NetworkViewMode = 'virtual-lab' | 'planned';

export type PlannedNodeKind =
  | 'router'
  | 'switch'
  | 'server'
  | 'workstation'
  | 'vlan';

export interface PlannedTopologyNode {
  id: string;
  kind: PlannedNodeKind;
  name: string;
  subtitle: string;
  role: string;
  vlanId?: number;
  vlanName?: string;
  ipAddress: string;
  networkCidr?: string;
  subnetMask?: string;
  gateway?: string;
  interfaceInfo?: string;
  x: number;
  y: number;
  notes: string[];
}

export interface PlannedTopologyLink {
  id: string;
  from: string;
  to: string;
  label: string;
  isTrunk?: boolean;
}

export interface PlannedVlanGroupSpec {
  id: string;
  vlanId: number;
  name: string;
  networkCidr: string;
  subnetMask: string;
  gateway: string;
  memberNodeIds: string[];
  x: number;
  y: number;
  width: number;
  height: number;
  summary: string;
}

/**
 * Static documented Cisco Packet Tracer Router-on-a-Stick VLSM architecture.
 * Strictly static planning documentation — never treated as live telemetry.
 */
export const PLANNED_VLANS: PlannedVlanGroupSpec[] = [
  {
    id: 'vlan-10',
    vlanId: 10,
    name: 'VLAN 10 — Servers',
    networkCidr: '192.168.10.0/29',
    subnetMask: '255.255.255.248',
    gateway: '192.168.10.1',
    memberNodeIds: ['planned-wazuh', 'planned-ws01'],
    x: 40,
    y: 325,
    width: 260,
    height: 215,
    summary: 'Isolated server segment hosting SIEM Manager and Domain/AD server.',
  },
  {
    id: 'vlan-20',
    vlanId: 20,
    name: 'VLAN 20 — Users',
    networkCidr: '192.168.10.16/28',
    subnetMask: '255.255.255.240',
    gateway: '192.168.10.17',
    memberNodeIds: ['planned-user-1', 'planned-user-2'],
    x: 330,
    y: 325,
    width: 260,
    height: 215,
    summary: 'Standard user workstation segment with up to 14 usable host addresses.',
  },
  {
    id: 'vlan-30',
    vlanId: 30,
    name: 'VLAN 30 — Administration',
    networkCidr: '192.168.10.8/29',
    subnetMask: '255.255.255.248',
    gateway: '192.168.10.9',
    memberNodeIds: ['planned-admin-1'],
    x: 620,
    y: 325,
    width: 240,
    height: 215,
    summary: 'Dedicated administrative management segment for privileged SOC/IT access.',
  },
];

export const PLANNED_TOPOLOGY_NODES: PlannedTopologyNode[] = [
  {
    id: 'cisco-2911',
    kind: 'router',
    name: 'Cisco 2911',
    subtitle: 'Router-on-a-Stick',
    role: 'Inter-VLAN Routing & Default Gateways (802.1Q Subinterfaces)',
    ipAddress: 'Gi0/0.10: .1 | Gi0/0.20: .17 | Gi0/0.30: .9',
    interfaceInfo: 'Gi0/0 (802.1Q Trunk Subinterfaces)',
    x: 450,
    y: 72,
    notes: [
      'Subinterface Gi0/0.10 serves VLAN 10 gateway 192.168.10.1/29',
      'Subinterface Gi0/0.20 serves VLAN 20 gateway 192.168.10.17/28',
      'Subinterface Gi0/0.30 serves VLAN 30 gateway 192.168.10.9/29',
      'Static Packet Tracer design — router operational status is not live telemetry.',
    ],
  },
  {
    id: 'cisco-2960',
    kind: 'switch',
    name: 'Cisco 2960',
    subtitle: 'Layer 2 Access Switch',
    role: '802.1Q Trunk & VLAN Access Segmentation',
    ipAddress: 'L2 Switch (Trunk Fa0/1)',
    interfaceInfo: 'Fa0/1 (802.1Q Trunk to Cisco 2911 Gi0/0)',
    x: 450,
    y: 202,
    notes: [
      'Uplink Fa0/1 carries tagged frames for VLANs 10, 20, and 30.',
      'Access ports isolate Servers, Users, and Administration segments.',
      'Static Packet Tracer design — switch status and port counters are not live telemetry.',
    ],
  },
  {
    id: 'planned-wazuh',
    kind: 'server',
    name: 'Wazuh Server',
    subtitle: '192.168.10.2',
    role: 'SIEM Manager & Log Collector (Planned VLAN 10)',
    vlanId: 10,
    vlanName: 'Servers',
    ipAddress: '192.168.10.2',
    networkCidr: '192.168.10.0/29',
    subnetMask: '255.255.255.248',
    gateway: '192.168.10.1',
    x: 103,
    y: 448,
    notes: [
      'Planned static server IP inside VLAN 10 (192.168.10.0/29).',
      'Static Packet Tracer design — distinct from operational Virtual Lab IP 192.168.56.40.',
    ],
  },
  {
    id: 'planned-ws01',
    kind: 'server',
    name: 'Windows Server',
    subtitle: '192.168.10.3',
    role: 'Domain Controller / AD / DNS (Planned VLAN 10)',
    vlanId: 10,
    vlanName: 'Servers',
    ipAddress: '192.168.10.3',
    networkCidr: '192.168.10.0/29',
    subnetMask: '255.255.255.248',
    gateway: '192.168.10.1',
    x: 237,
    y: 448,
    notes: [
      'Planned static server IP inside VLAN 10 (192.168.10.0/29).',
      'Static Packet Tracer design — distinct from operational Virtual Lab IP 192.168.56.10.',
    ],
  },
  {
    id: 'planned-user-1',
    kind: 'workstation',
    name: 'User Workstation 1',
    subtitle: 'VLAN 20 Host',
    role: 'End-User Endpoint (Planned VLAN 20)',
    vlanId: 20,
    vlanName: 'Users',
    ipAddress: 'Assigned in 192.168.10.16/28',
    networkCidr: '192.168.10.16/28',
    subnetMask: '255.255.255.240',
    gateway: '192.168.10.17',
    x: 393,
    y: 448,
    notes: [
      'Allocated within VLAN 20 usable range (192.168.10.18 – 192.168.10.30).',
      'Static Packet Tracer design — not live telemetry.',
    ],
  },
  {
    id: 'planned-user-2',
    kind: 'workstation',
    name: 'User Workstation 2',
    subtitle: 'VLAN 20 Host',
    role: 'End-User Endpoint (Planned VLAN 20)',
    vlanId: 20,
    vlanName: 'Users',
    ipAddress: 'Assigned in 192.168.10.16/28',
    networkCidr: '192.168.10.16/28',
    subnetMask: '255.255.255.240',
    gateway: '192.168.10.17',
    x: 527,
    y: 448,
    notes: [
      'Allocated within VLAN 20 usable range (192.168.10.18 – 192.168.10.30).',
      'Static Packet Tracer design — not live telemetry.',
    ],
  },
  {
    id: 'planned-admin-1',
    kind: 'workstation',
    name: 'Admin Workstation',
    subtitle: 'VLAN 30 Host',
    role: 'Administrative Management Endpoint (Planned VLAN 30)',
    vlanId: 30,
    vlanName: 'Administration',
    ipAddress: 'Assigned in 192.168.10.8/29',
    networkCidr: '192.168.10.8/29',
    subnetMask: '255.255.255.248',
    gateway: '192.168.10.9',
    x: 740,
    y: 448,
    notes: [
      'Allocated within VLAN 30 usable range (192.168.10.10 – 192.168.10.14).',
      'Static Packet Tracer design — not live telemetry.',
    ],
  },
];

export const PLANNED_TOPOLOGY_LINKS: PlannedTopologyLink[] = [
  {
    id: 'link-trunk',
    from: 'cisco-2911',
    to: 'cisco-2960',
    label: '802.1Q Trunk (VLAN 10, 20, 30)',
    isTrunk: true,
  },
  {
    id: 'link-sw-v10',
    from: 'cisco-2960',
    to: 'vlan-10',
    label: 'Access · VLAN 10',
  },
  {
    id: 'link-sw-v20',
    from: 'cisco-2960',
    to: 'vlan-20',
    label: 'Access · VLAN 20',
  },
  {
    id: 'link-sw-v30',
    from: 'cisco-2960',
    to: 'vlan-30',
    label: 'Access · VLAN 30',
  },
];

export type VirtualLabNodeKind =
  | 'dashboard'
  | 'wazuh-manager'
  | 'wazuh-indexer'
  | 'endpoint-server'
  | 'endpoint-workstation';

export interface VirtualLabStaticNode {
  id: string;
  kind: VirtualLabNodeKind;
  name: string;
  role: string;
  configuredIp: string;
  networkSegment: string;
  subnetMask: string;
  osExpected?: string;
  matchAgentName?: string;
  x: number;
  y: number;
  description: string;
}

export const VIRTUAL_LAB_NETWORK_SEGMENT = {
  name: 'VirtualBox Host-Only Network',
  cidr: '192.168.56.0/24',
  subnetMask: '255.255.255.0',
  hostAdapterIp: '192.168.56.1',
};

/**
 * Static inventory of the VirtualBox operational environment.
 * Configured IPs remain strictly separated from live Wazuh Manager / Indexer telemetry.
 */
export const VIRTUAL_LAB_STATIC_NODES: VirtualLabStaticNode[] = [
  {
    id: 'lab-dashboard',
    kind: 'dashboard',
    name: 'NEXUS SOC (UI + BFF)',
    role: 'React Frontend & Loopback Node.js BFF',
    configuredIp: '127.0.0.1:3001 (BFF) · 127.0.0.1:5173 (UI)',
    networkSegment: 'Local Host Loopback (127.0.0.1)',
    subnetMask: '255.0.0.0 (Loopback)',
    x: 450,
    y: 78,
    description:
      'In the original lab, the browser never connected directly to Wazuh: the loopback Node.js BFF (127.0.0.1:3001) mediated HTTPS REST API requests to 192.168.56.40:55000 and read-only Indexer queries through the local SSH tunnel (127.0.0.1:19200). In Demo Mode, all telemetry is served locally inside the browser.',
  },
  {
    id: 'lab-manager',
    kind: 'wazuh-manager',
    name: 'Wazuh Manager',
    role: 'SIEM Manager & REST API (:55000 / :1514)',
    configuredIp: '192.168.56.40',
    networkSegment: '192.168.56.0/24 (VirtualBox Host-Only)',
    subnetMask: '255.255.255.0',
    x: 245,
    y: 222,
    description:
      'Hosted on the Wazuh Server VM (192.168.56.40). In the original lab, receives agent keep-alive and events on ports 1514/1515 and exposes the HTTPS REST API (:55000) to the local BFF.',
  },
  {
    id: 'lab-indexer',
    kind: 'wazuh-indexer',
    name: 'Wazuh Indexer',
    role: 'OpenSearch Alert Store (Host 192.168.56.40)',
    configuredIp: '192.168.56.40 (Lab SSH Tunnel: 127.0.0.1:19200)',
    networkSegment: '192.168.56.0/24 · Accessed via Local SSH Tunnel',
    subnetMask: '255.255.255.0',
    x: 655,
    y: 222,
    description:
      'Runs on the Wazuh Server VM (192.168.56.40) storing wazuh-alerts-*. In the original lab, the BFF queried it read-only via HTTPS over a local SSH port-forward at 127.0.0.1:19200 (tunnel endpoint, not the Indexer physical IP).',
  },
  {
    id: 'lab-ws01',
    kind: 'endpoint-server',
    name: 'NEXUS-WS01',
    role: 'Windows Server 2016 · AD / DNS / GPO',
    configuredIp: '192.168.56.10',
    networkSegment: '192.168.56.0/24 (VirtualBox Host-Only)',
    subnetMask: '255.255.255.0',
    osExpected: 'Windows Server 2016',
    matchAgentName: 'NEXUS-WS01',
    x: 170,
    y: 432,
    description:
      'Monitored domain controller VM sending security event logs through the Wazuh agent to 192.168.56.40.',
  },
  {
    id: 'lab-win01',
    kind: 'endpoint-workstation',
    name: 'NEXUS-WIN01',
    role: 'Windows 10 Workstation · Wazuh Agent',
    configuredIp: '192.168.56.20',
    networkSegment: '192.168.56.0/24 (VirtualBox Host-Only)',
    subnetMask: '255.255.255.0',
    osExpected: 'Windows 10',
    matchAgentName: 'NEXUS-WIN01',
    x: 450,
    y: 432,
    description:
      'Monitored Windows 10 endpoint VM reporting security events and agent heartbeat to Wazuh Manager.',
  },
  {
    id: 'lab-win02',
    kind: 'endpoint-workstation',
    name: 'NEXUS-WIN02',
    role: 'Windows 10 Workstation · Wazuh Agent',
    configuredIp: '192.168.56.21',
    networkSegment: '192.168.56.0/24 (VirtualBox Host-Only)',
    subnetMask: '255.255.255.0',
    osExpected: 'Windows 10',
    matchAgentName: 'NEXUS-WIN02',
    x: 730,
    y: 432,
    description:
      'Monitored Windows 10 endpoint VM reporting security events and agent heartbeat to Wazuh Manager.',
  },
];
