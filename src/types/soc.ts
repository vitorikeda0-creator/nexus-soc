export type NavigationTab =
  | 'overview'
  | 'alerts'
  | 'endpoints'
  | 'network'
  | 'investigations'
  | 'settings';

export type TimeRangeOption = '24h' | '7d' | '30d';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';

export type WazuhConnectionState =
  | 'connected'
  | 'demo'
  | 'unconfigured'
  | 'auth_error'
  | 'tls_error'
  | 'unreachable'
  | 'invalid_response'
  | 'no_data'
  | 'bff_unreachable';

export type WazuhAgentConnectionStatus =
  | 'active'
  | 'disconnected'
  | 'pending'
  | 'never_connected';

export interface ConnectionStatus {
  connected: boolean;
  state?: WazuhConnectionState;
  label: string;
  detail: string;
  lastChecked: string | null;
}

export interface SeveritySummary {
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
  deltas: Record<SeverityLevel, number | null>;
}

export interface AlertTrendPoint {
  hour: string;
  count: number | null;
}

export interface EndpointSummary {
  total: number | null;
  active: number | null;
  disconnected: number | null;
  synchronized: number | null;
  syncPercentage: number | null;
}

export type InfrastructureNodeType =
  | 'wazuh-server'
  | 'windows-server'
  | 'workstation';

export type InfrastructureOperationalStatus =
  | 'online'
  | 'offline'
  | 'unverified';

export interface MonitoredEndpoint {
  id: string;
  name: string;
  status: WazuhAgentConnectionStatus;
}

export interface InfrastructureNode {
  id: string;
  name: string;
  roleOrSubtitle: string;
  ipOrHost: string;
  type: InfrastructureNodeType;
  status: InfrastructureOperationalStatus;
  agentId?: string | null;
  agentStatus?: WazuhAgentConnectionStatus | null;
  statusLabel?: string;
  statusNote?: string;
}

export interface PlannedVlan {
  id: string;
  vlanLabel: string;
  name: string;
  subnet: string;
  iconType: 'servers' | 'users' | 'administration';
}

export interface RecentAlertItem {
  id: string;
  severity: SeverityLevel;
  ruleLevel?: number;
  description: string;
  agent: string;
  agentId?: string;
  timestamp: string;
  eventId: string;
}

export interface OverviewAgentsApiResponse {
  connection: ConnectionStatus;
  endpointSummary: EndpointSummary;
  infrastructureNodes: InfrastructureNode[];
  monitoredEndpoints: MonitoredEndpoint[];
}

export interface OverviewAlertsApiResponse {
  indexerConnection: ConnectionStatus;
  timeRange: TimeRangeOption;
  totalAlerts: number | null;
  severitySummary: SeveritySummary;
  alertTrend: AlertTrendPoint[];
  recentAlerts: RecentAlertItem[];
}

export interface SocOverviewSnapshot {
  connection: ConnectionStatus;
  indexerConnection: ConnectionStatus;
  totalAlerts?: number | null;
  severitySummary: SeveritySummary;
  alertTrend: AlertTrendPoint[];
  endpointSummary: EndpointSummary;
  infrastructureNodes: InfrastructureNode[];
  monitoredEndpoints?: MonitoredEndpoint[];
  plannedVlans: PlannedVlan[];
  recentAlerts: RecentAlertItem[];
}

export type AlertSeverityFilter = 'all' | SeverityLevel;

export interface AlertMitreMetadata {
  ids: string[];
  tactics: string[];
  techniques: string[];
}

export interface AlertNormalizedMetadata {
  decoderName: string | null;
  location: string | null;
  managerName: string | null;
  ruleGroups: string[];
  ruleFiredTimes: number | null;
  windowsChannel: string | null;
  windowsProvider: string | null;
  windowsComputer: string | null;
  windowsSeverity: string | null;
  subjectUser: string | null;
  targetUser: string | null;
  logonType: string | null;
  processName: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  syscheckPath: string | null;
  syscheckEvent: string | null;
  complianceStandards: string[];
}

export interface SecurityAlertRecord {
  id: string;
  documentId?: string;
  indexName?: string;
  timestamp: string;
  rawTimestamp: string | null;
  severity: SeverityLevel;
  ruleLevel: number;
  ruleId: string;
  description: string;
  agentName: string;
  agentId: string | null;
  agentIp: string | null;
  windowsEventId: string | null;
  mitre: AlertMitreMetadata | null;
  metadata: AlertNormalizedMetadata;
}

export interface AlertsFilterParams {
  range: TimeRangeOption;
  severity: AlertSeverityFilter;
  agent: string;
  search: string;
  page: number;
  pageSize: number;
}

export interface AlertsPaginationMeta {
  page: number;
  pageSize: number;
  totalItems: number;
  totalPages: number;
  maxResultWindow: number;
  windowCapped: boolean;
}

export interface AlertsModuleApiResponse {
  indexerConnection: ConnectionStatus;
  filters: AlertsFilterParams;
  severitySummary: SeveritySummary;
  availableAgents: string[];
  alerts: SecurityAlertRecord[];
  pagination: AlertsPaginationMeta;
  partialFailure?: boolean;
}

export type WazuhConfigSyncStatus = 'synced' | 'not synced' | 'unknown';

export interface EndpointOsInfo {
  name: string | null;
  version: string | null;
  arch: string | null;
  platform: string | null;
  build: string | null;
  displayName: string;
}

export interface MonitoredEndpointDetail {
  id: string;
  name: string;
  ip: string | null;
  registerIp: string | null;
  status: WazuhAgentConnectionStatus;
  groupConfigStatus: WazuhConfigSyncStatus;
  groups: string[];
  version: string | null;
  lastKeepAlive: string | null;
  rawLastKeepAlive: string | null;
  dateAdd: string | null;
  rawDateAdd: string | null;
  manager: string | null;
  nodeName: string | null;
  configSum: string | null;
  mergedSum: string | null;
  os: EndpointOsInfo;
}

export interface EndpointsModuleApiResponse {
  connection: ConnectionStatus;
  endpointSummary: EndpointSummary;
  endpoints: MonitoredEndpointDetail[];
  availableOsList: string[];
}

export interface EndpointAlertsApiResponse {
  indexerConnection: ConnectionStatus;
  agentId: string;
  timeRange: TimeRangeOption;
  totalAlerts: number | null;
  severitySummary: SeveritySummary;
  recentAlerts: SecurityAlertRecord[];
}

export interface NetworkAgentAlertMetrics {
  total: number;
  severity: SeveritySummary;
}

export interface NetworkLiveApiResponse {
  managerConnection: ConnectionStatus;
  indexerConnection: ConnectionStatus;
  timeRange: TimeRangeOption;
  endpoints: MonitoredEndpointDetail[];
  agentAlertCounts: Record<string, NetworkAgentAlertMetrics>;
  totalAlertsInRange: number | null;
}

export type InvestigationPriority = SeverityLevel;

export type InvestigationStatus = 'open' | 'investigating' | 'resolved';

export interface InvestigationAlertRef {
  refKey: string;
  alertId: string;
  documentId: string | null;
  indexName: string | null;
  timestamp: string;
  rawTimestamp: string | null;
  severity: SeverityLevel;
  ruleLevel: number;
  ruleId: string;
  description: string;
  agentName: string;
  agentId: string | null;
  addedAt: string;
}

export interface InvestigationAnalystNote {
  id: string;
  createdAt: string;
  content: string;
}

export interface InvestigationRecord {
  id: string;
  title: string;
  description: string;
  priority: InvestigationPriority;
  status: InvestigationStatus;
  createdAt: string;
  updatedAt: string;
  alertRefs: InvestigationAlertRef[];
  manualEndpoints: string[];
  analystNotes: InvestigationAnalystNote[];
  conclusion: string;
}

export interface InvestigationEvidenceApiResponse {
  indexerConnection: ConnectionStatus;
  requestedRefs: string[];
  evidence: SecurityAlertRecord[];
  missingRefs: string[];
  partialFailure?: boolean;
}

export type RefreshIntervalSeconds = 15 | 30 | 60 | 300;

export type TimestampFormatOption = 'iso-24h' | 'locale-short' | 'iso-8601';

export type TimezoneDisplayMode = 'America/Sao_Paulo' | 'utc';

export interface MonitoringPreferences {
  autoRefreshEnabled: boolean;
  refreshIntervalSeconds: RefreshIntervalSeconds;
  defaultTimeRange: TimeRangeOption;
  timestampFormat: TimestampFormatOption;
  timezoneMode: TimezoneDisplayMode;
}

export interface DiagnosticsSecurityChecks {
  loopbackOnlyBff: boolean;
  globalTlsBypassDisabled: boolean;
  managerTlsConfigured: boolean;
  indexerTlsConfigured: boolean;
  indexerPatternRestricted: boolean;
  frontendAuthImplemented: boolean;
}

export interface SystemDiagnosticsApiResponse {
  dataMode?: 'live' | 'demo';
  checkedAt: string;
  backend: {
    status: 'online' | 'unreachable';
    address: string;
    appVersion: string | null;
    nodeVersion: string;
    lastChecked: string;
  };
  wazuhManager: {
    connection: ConnectionStatus;
    configuredUrl: string | null;
    tlsVerification: string;
    latencyMs: number | null;
    agentSummary: EndpointSummary;
  };
  wazuhIndexer: {
    connection: ConnectionStatus;
    configuredUrl: string | null;
    indexPattern: string | null;
    tlsVerification: string;
    latencyMs: number | null;
    indexedAlertsTotal: number | null;
  };
  securityChecks: DiagnosticsSecurityChecks;
}

