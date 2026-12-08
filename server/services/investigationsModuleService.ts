import {
  ALLOWED_SOURCE_FIELDS,
  MAX_EVIDENCE_REFS_PER_QUERY,
  normalizeSecurityAlertHit,
  validateEvidenceRefs,
} from '../../src/domain/alertsDomain.ts';
import type {
  ConnectionStatus,
  InvestigationEvidenceApiResponse,
} from '../../src/types/soc.ts';
import {
  WazuhClientError,
  type WazuhErrorCode,
  type WazuhIndexerSearchClient,
} from '../types/wazuh.ts';
import { INDEXER_ERROR_STATE_MAP } from './indexerQueryHelpers.ts';

export { MAX_EVIDENCE_REFS_PER_QUERY };

export function parseEvidenceRefsParam(rawRefs?: string | null): string[] {
  const result = validateEvidenceRefs(rawRefs);
  if (!result.valid) {
    throw new WazuhClientError(
      'INVALID_RESPONSE',
      `Invalid alert reference identifier "${result.invalidToken.slice(0, 24)}".`,
    );
  }
  return result.refs;
}

export function buildEvidenceLookupQuery(
  refs: string[],
): Record<string, unknown> {
  return {
    from: 0,
    size: Math.min(MAX_EVIDENCE_REFS_PER_QUERY, Math.max(1, refs.length)),
    track_total_hits: true,
    sort: [{ timestamp: { order: 'asc' } }],
    _source: ALLOWED_SOURCE_FIELDS,
    query: {
      bool: {
        should: [{ ids: { values: refs } }, { terms: { id: refs } }],
        minimum_should_match: 1,
      },
    },
  };
}

export function buildErrorInvestigationEvidenceResponse(
  error: unknown,
  requestedRefs: string[],
  checkedAt: string = new Date().toISOString(),
): InvestigationEvidenceApiResponse {
  const code: WazuhErrorCode =
    error instanceof WazuhClientError ? error.code : 'UNREACHABLE';
  const mapping = INDEXER_ERROR_STATE_MAP[code];
  const detail =
    error instanceof Error
      ? error.message
      : 'Unexpected failure querying Wazuh Indexer for investigation evidence.';

  const indexerConnection: ConnectionStatus = {
    connected: false,
    state: mapping.state,
    label: mapping.label,
    detail,
    lastChecked: checkedAt,
  };

  return {
    indexerConnection,
    requestedRefs,
    evidence: [],
    missingRefs: [],
  };
}

export async function getInvestigationEvidenceSnapshot(
  indexerClient: WazuhIndexerSearchClient,
  rawRefs?: string | null,
  now: () => Date = () => new Date(),
): Promise<InvestigationEvidenceApiResponse> {
  const checkedAt = now().toISOString();
  let requestedRefs: string[] = [];

  try {
    requestedRefs = parseEvidenceRefsParam(rawRefs);

    if (requestedRefs.length === 0) {
      return {
        indexerConnection: {
          connected: true,
          state: 'no_data',
          label: 'Indexer: Connected',
          detail: 'No alert references attached to this investigation.',
          lastChecked: checkedAt,
        },
        requestedRefs: [],
        evidence: [],
        missingRefs: [],
      };
    }

    const queryBody = buildEvidenceLookupQuery(requestedRefs);
    const response = await indexerClient.searchAlerts(queryBody);

    const evidence = (response.hits?.hits ?? []).map(normalizeSecurityAlertHit);
    const partialFailure = Boolean(
      response._shards && response._shards.failed > 0,
    );

    const foundIds = new Set<string>();
    for (const record of evidence) {
      foundIds.add(record.id);
      if (record.documentId) {
        foundIds.add(record.documentId);
      }
    }

    const missingRefs = requestedRefs.filter((ref) => !foundIds.has(ref));

    const indexerConnection: ConnectionStatus = {
      connected: true,
      state: evidence.length > 0 ? 'connected' : 'no_data',
      label: 'Indexer: Connected',
      detail: `Verified ${evidence.length} of ${requestedRefs.length} referenced alert records in Wazuh Indexer`,
      lastChecked: checkedAt,
    };

    return {
      indexerConnection,
      requestedRefs,
      evidence,
      missingRefs,
      partialFailure,
    };
  } catch (error) {
    return buildErrorInvestigationEvidenceResponse(
      error,
      requestedRefs,
      checkedAt,
    );
  }
}
