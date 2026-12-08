import type {
  WazuhAgentsListResponse,
  WazuhIndexerSearchResponse,
  WazuhSummaryStatusResponse,
} from '../../src/domain/wazuhTypes.ts';

export type {
  WazuhAgentOsRaw,
  WazuhAgentRawItem,
  WazuhAgentsListResponse,
  WazuhIndexerAgentBucket,
  WazuhIndexerDateHistogramBucket,
  WazuhIndexerHit,
  WazuhIndexerHitSource,
  WazuhIndexerSearchResponse,
  WazuhIndexerSeverityBucket,
  WazuhIndexerTermsBucket,
  WazuhSummaryStatusResponse,
} from '../../src/domain/wazuhTypes.ts';

export type WazuhErrorCode =
  | 'UNCONFIGURED'
  | 'AUTH_ERROR'
  | 'TLS_ERROR'
  | 'UNREACHABLE'
  | 'INVALID_RESPONSE';

export class WazuhClientError extends Error {
  readonly code: WazuhErrorCode;

  constructor(code: WazuhErrorCode, message: string) {
    super(message);
    this.name = 'WazuhClientError';
    this.code = code;
  }
}

export interface WazuhApiClient {
  getAgentsSummaryStatus(): Promise<WazuhSummaryStatusResponse>;
  getAgentsList(): Promise<WazuhAgentsListResponse>;
  getAgentsDetailed?(): Promise<WazuhAgentsListResponse>;
}

export interface WazuhIndexerSearchClient {
  searchAlerts(
    queryBody: Record<string, unknown>,
  ): Promise<WazuhIndexerSearchResponse>;
}
