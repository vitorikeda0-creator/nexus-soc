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
} from '../types/soc.ts';
import {
  createSocDataProvider,
  getActiveSocDataProvider,
  readConfiguredProviderMode,
  resolveSocDataProviderMode,
} from './providers/providerSelector.ts';
import type {
  AlertsCsvExportResult,
  SocDataProvider,
  SocDataProviderMode,
} from './providers/types.ts';

export {
  createSocDataProvider,
  getActiveSocDataProvider,
  readConfiguredProviderMode,
  resolveSocDataProviderMode,
};
export type { AlertsCsvExportResult, SocDataProvider, SocDataProviderMode };

export function getActiveDataProviderMode(): SocDataProviderMode {
  return getActiveSocDataProvider().mode;
}

/**
 * Public frontend data facade.
 * Delegates every telemetry operation to the explicitly selected SocDataProvider
 * without exposing backend credentials or coupling React components to transport details.
 */
export function fetchSocOverview(
  timeRange: TimeRangeOption = '24h',
  signal?: AbortSignal,
): Promise<SocOverviewSnapshot> {
  return getActiveSocDataProvider().fetchSocOverview(timeRange, signal);
}

export function fetchPaginatedAlerts(
  params: AlertsFilterParams,
  signal?: AbortSignal,
): Promise<AlertsModuleApiResponse> {
  return getActiveSocDataProvider().fetchPaginatedAlerts(params, signal);
}

export function exportAlertsCsv(
  params: Pick<AlertsFilterParams, 'range' | 'severity' | 'agent' | 'search'>,
): Promise<AlertsCsvExportResult> {
  return getActiveSocDataProvider().exportAlertsCsv(params);
}

export function fetchEndpointsInventory(
  signal?: AbortSignal,
): Promise<EndpointsModuleApiResponse> {
  return getActiveSocDataProvider().fetchEndpointsInventory(signal);
}

export function fetchEndpointAlerts(
  agentId: string,
  timeRange: TimeRangeOption,
  signal?: AbortSignal,
): Promise<EndpointAlertsApiResponse> {
  return getActiveSocDataProvider().fetchEndpointAlerts(
    agentId,
    timeRange,
    signal,
  );
}

export function fetchNetworkLiveSnapshot(
  timeRange: TimeRangeOption,
  signal?: AbortSignal,
): Promise<NetworkLiveApiResponse> {
  return getActiveSocDataProvider().fetchNetworkLiveSnapshot(timeRange, signal);
}

export function fetchInvestigationEvidence(
  refs: string[],
  signal?: AbortSignal,
): Promise<InvestigationEvidenceApiResponse> {
  return getActiveSocDataProvider().fetchInvestigationEvidence(refs, signal);
}

export function fetchSystemDiagnostics(
  signal?: AbortSignal,
): Promise<SystemDiagnosticsApiResponse> {
  return getActiveSocDataProvider().fetchSystemDiagnostics(signal);
}
