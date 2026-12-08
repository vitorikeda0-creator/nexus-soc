import type { WazuhDemoDataset } from '../../domain/wazuhTypes.ts';
import type { StorageLike } from '../../utils/investigationStorage.ts';
import type {
  AlertsFilterParams,
  AlertsModuleApiResponse,
  EndpointAlertsApiResponse,
  EndpointsModuleApiResponse,
  InvestigationEvidenceApiResponse,
  NetworkLiveApiResponse,
  SocOverviewSnapshot,
  SystemDiagnosticsApiResponse,
  TimeRangeOption,
} from '../../types/soc.ts';

export type SocDataProviderMode = 'live' | 'demo';

export interface AlertsCsvExportResult {
  csv: string;
  exportedCount: number;
  totalMatching: number;
  exportLimit: number;
}

export interface DemoSocProviderOptions {
  dataset?: WazuhDemoDataset | null;
  now?: () => Date;
  storage?: StorageLike | null;
}

export class DemoProviderNotReadyError extends Error {
  readonly code = 'DEMO_DATASET_NOT_LOADED' as const;

  constructor(
    message = 'Demonstration dataset is not loaded yet (scheduled for Stage 3).',
  ) {
    super(message);
    this.name = 'DemoProviderNotReadyError';
  }
}

/**
 * Typed data-source contract for the six NEXUS SOC modules.
 *
 * Scope boundary:
 * - Covers exclusively external telemetry / backend-backed queries
 *   (Overview, Alerts, Endpoints, Network Virtual Lab, Investigation Evidence,
 *   and System Diagnostics).
 * - Purely browser-local capabilities (Investigations CRUD/Markdown export,
 *   Settings preferences, timestamp formatting, and static Packet Tracer VLSM
 *   topology) remain decoupled from this provider.
 */
export interface SocDataProvider {
  readonly mode: SocDataProviderMode;
  readonly label: string;

  fetchSocOverview(
    timeRange?: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<SocOverviewSnapshot>;

  fetchPaginatedAlerts(
    params: AlertsFilterParams,
    signal?: AbortSignal,
  ): Promise<AlertsModuleApiResponse>;

  exportAlertsCsv(
    params: Pick<AlertsFilterParams, 'range' | 'severity' | 'agent' | 'search'>,
  ): Promise<AlertsCsvExportResult>;

  fetchEndpointsInventory(
    signal?: AbortSignal,
  ): Promise<EndpointsModuleApiResponse>;

  fetchEndpointAlerts(
    agentId: string,
    timeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<EndpointAlertsApiResponse>;

  fetchNetworkLiveSnapshot(
    timeRange: TimeRangeOption,
    signal?: AbortSignal,
  ): Promise<NetworkLiveApiResponse>;

  fetchInvestigationEvidence(
    refs: string[],
    signal?: AbortSignal,
  ): Promise<InvestigationEvidenceApiResponse>;

  fetchSystemDiagnostics(
    signal?: AbortSignal,
  ): Promise<SystemDiagnosticsApiResponse>;
}

