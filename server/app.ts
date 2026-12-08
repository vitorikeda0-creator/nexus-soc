import http from 'node:http';
import type {
  AlertsModuleApiResponse,
  ConnectionStatus,
  EndpointAlertsApiResponse,
  EndpointsModuleApiResponse,
  InvestigationEvidenceApiResponse,
  NetworkLiveApiResponse,
  OverviewAgentsApiResponse,
  OverviewAlertsApiResponse,
  SystemDiagnosticsApiResponse,
  TimeRangeOption,
} from '../src/types/soc.ts';
import {
  buildErrorAlertsOverviewResponse,
  parseTimeRangeOption,
} from './services/alertOverviewService.ts';
import {
  MAX_CSV_EXPORT_RECORDS,
  buildErrorAlertsModuleResponse,
  validateAlertsFilterParams,
  type RawAlertsQueryParams,
} from './services/alertsModuleService.ts';
import {
  buildErrorEndpointAlertsResponse,
  buildErrorEndpointsModuleResponse,
} from './services/endpointsModuleService.ts';
import { buildErrorInvestigationEvidenceResponse } from './services/investigationsModuleService.ts';
import { WazuhClientError } from './types/wazuh.ts';

const LOOPBACK_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '::1']);
const MAX_REQUEST_URL_LENGTH = 4096;

const SECURITY_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};

export function isLoopbackHostname(rawHost: string): boolean {
  const normalized = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return LOOPBACK_HOSTNAMES.has(normalized);
}

export function extractValidatedHostHeaderHostname(
  hostHeader: string | undefined,
): string | null {
  if (!hostHeader) return null;
  const trimmed = hostHeader.trim();
  if (!trimmed || /[\s,@/\\]/.test(trimmed)) {
    return null;
  }

  try {
    const parsed = new URL(`http://${trimmed}`);
    if (parsed.username || parsed.password || parsed.pathname !== '/') {
      return null;
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return LOOPBACK_HOSTNAMES.has(hostname) ? hostname : null;
  } catch {
    return null;
  }
}

function validateLoopbackRequestOrigin(req: http.IncomingMessage): string | null {
  if (!extractValidatedHostHeaderHostname(req.headers.host)) {
    return 'Forbidden: Host header must reference local loopback.';
  }

  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.trim()) {
    try {
      const parsedOrigin = new URL(origin.trim());
      if (
        (parsedOrigin.protocol !== 'http:' &&
          parsedOrigin.protocol !== 'https:') ||
        !isLoopbackHostname(parsedOrigin.hostname)
      ) {
        return 'Forbidden: Origin must reference local loopback.';
      }
    } catch {
      return 'Forbidden: Malformed Origin header.';
    }
  }

  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite === 'cross-site') {
    return 'Forbidden: Cross-site API requests are not permitted.';
  }

  return null;
}

function writeJsonResponse(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    ...SECURITY_HEADERS,
  });
  res.end(body);
}

export interface CsvExportResult {
  csv: string;
  exportedCount: number;
  totalMatching: number;
  limitReached: boolean;
}

export function createBffServer(
  getOverviewSnapshot: () => Promise<OverviewAgentsApiResponse>,
  getAlertsSnapshot?: (
    timeRange: TimeRangeOption,
  ) => Promise<OverviewAlertsApiResponse>,
  getPaginatedAlerts?: (
    params: RawAlertsQueryParams,
  ) => Promise<AlertsModuleApiResponse>,
  exportAlertsCsv?: (params: RawAlertsQueryParams) => Promise<CsvExportResult>,
  getEndpointsInventory?: () => Promise<EndpointsModuleApiResponse>,
  getEndpointAlerts?: (
    agentId: string,
    range?: string | null,
  ) => Promise<EndpointAlertsApiResponse>,
  getNetworkLive?: (range?: string | null) => Promise<NetworkLiveApiResponse>,
  getInvestigationEvidence?: (
    rawRefs?: string | null,
  ) => Promise<InvestigationEvidenceApiResponse>,
  getSystemDiagnostics?: () => Promise<SystemDiagnosticsApiResponse>,
): http.Server {
  const server = http.createServer(async (req, res) => {
    try {
      const originError = validateLoopbackRequestOrigin(req);
      if (originError) {
        writeJsonResponse(res, 403, { error: originError });
        return;
      }

      const rawUrl = req.url ?? '/';
      if (rawUrl.length > MAX_REQUEST_URL_LENGTH) {
        writeJsonResponse(res, 414, { error: 'Request URI too long.' });
        return;
      }

      let requestUrl: URL;
      try {
        requestUrl = new URL(rawUrl, 'http://127.0.0.1');
      } catch {
        writeJsonResponse(res, 400, { error: 'Malformed request URL.' });
        return;
      }

      const pathname = requestUrl.pathname;

      if (req.method !== 'GET') {
        writeJsonResponse(res, 405, {
          error: 'Method Not Allowed',
        });
        return;
      }

      if (pathname === '/api/health') {
        try {
          const [agentSnapshot, alertSnapshot] = await Promise.all([
            getOverviewSnapshot(),
            getAlertsSnapshot ? getAlertsSnapshot('24h') : Promise.resolve(null),
          ]);
          const healthPayload = alertSnapshot
            ? {
              ...agentSnapshot.connection,
              indexer: alertSnapshot.indexerConnection,
            }
            : agentSnapshot.connection;
          writeJsonResponse(res, 200, healthPayload);
        } catch {
          writeJsonResponse(res, 200, {
            connected: false,
            state: 'unreachable',
            label: 'Wazuh: Unreachable',
            detail: 'Unexpected error evaluating Wazuh connection health.',
            lastChecked: new Date().toISOString(),
          } satisfies ConnectionStatus);
        }
        return;
      }

      if (pathname === '/api/overview/agents') {
        try {
          const snapshot = await getOverviewSnapshot();
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve overview agent telemetry.',
          });
        }
        return;
      }

      if (pathname === '/api/overview/alerts') {
        const timeRange = parseTimeRangeOption(
          requestUrl.searchParams.get('range'),
        );
        try {
          const snapshot = getAlertsSnapshot
            ? await getAlertsSnapshot(timeRange)
            : buildErrorAlertsOverviewResponse(
              new WazuhClientError(
                'UNCONFIGURED',
                'Wazuh Indexer integration service is not configured.',
              ),
              timeRange,
            );
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve overview alert telemetry.',
          });
        }
        return;
      }

      if (pathname === '/api/alerts') {
        const rawParams: RawAlertsQueryParams = {
          range: requestUrl.searchParams.get('range'),
          severity: requestUrl.searchParams.get('severity'),
          agent: requestUrl.searchParams.get('agent'),
          search: requestUrl.searchParams.get('search'),
          page: requestUrl.searchParams.get('page'),
          pageSize: requestUrl.searchParams.get('pageSize'),
        };

        try {
          const snapshot = getPaginatedAlerts
            ? await getPaginatedAlerts(rawParams)
            : buildErrorAlertsModuleResponse(
              new WazuhClientError(
                'UNCONFIGURED',
                'Wazuh Indexer alerts module service is not configured.',
              ),
              validateAlertsFilterParams(rawParams),
            );
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve paginated alerts.',
          });
        }
        return;
      }

      if (pathname === '/api/alerts/export') {
        const rawParams: RawAlertsQueryParams = {
          range: requestUrl.searchParams.get('range'),
          severity: requestUrl.searchParams.get('severity'),
          agent: requestUrl.searchParams.get('agent'),
          search: requestUrl.searchParams.get('search'),
        };

        if (!exportAlertsCsv) {
          writeJsonResponse(res, 503, {
            error: 'CSV export service is not configured.',
          });
          return;
        }

        try {
          const result = await exportAlertsCsv(rawParams);
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename="nexus-soc-alerts.csv"',
            ...SECURITY_HEADERS,
            'X-Exported-Count': String(result.exportedCount),
            'X-Total-Matching': String(result.totalMatching),
            'X-Export-Limit': String(MAX_CSV_EXPORT_RECORDS),
          });
          res.end(result.csv);
        } catch (error) {
          const message =
            error instanceof WazuhClientError
              ? error.message
              : 'Failed to export filtered alerts from Wazuh Indexer.';
          writeJsonResponse(res, 502, {
            error: message,
          });
        }
        return;
      }

      if (pathname === '/api/endpoints') {
        try {
          const snapshot = getEndpointsInventory
            ? await getEndpointsInventory()
            : buildErrorEndpointsModuleResponse(
              new WazuhClientError(
                'UNCONFIGURED',
                'Wazuh Manager endpoints service is not configured.',
              ),
              new Date().toISOString(),
            );
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve endpoints inventory.',
          });
        }
        return;
      }

      const endpointAlertsMatch = pathname.match(
        /^\/api\/endpoints\/([0-9a-zA-Z_-]{1,16})\/alerts$/,
      );
      if (endpointAlertsMatch) {
        const agentId = endpointAlertsMatch[1];
        const rawRange = requestUrl.searchParams.get('range');
        try {
          const snapshot = getEndpointAlerts
            ? await getEndpointAlerts(agentId, rawRange)
            : buildErrorEndpointAlertsResponse(
              new WazuhClientError(
                'UNCONFIGURED',
                'Wazuh Indexer endpoint alerts service is not configured.',
              ),
              agentId,
              parseTimeRangeOption(rawRange),
            );
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve endpoint security alerts.',
          });
        }
        return;
      }

      if (pathname === '/api/network/live') {
        const rawRange = requestUrl.searchParams.get('range');
        const timeRange = parseTimeRangeOption(rawRange);
        try {
          if (!getNetworkLive) {
            writeJsonResponse(res, 200, {
              managerConnection: {
                connected: false,
                state: 'unconfigured',
                label: 'Wazuh: Unconfigured',
                detail: 'Network live service is not configured.',
                lastChecked: new Date().toISOString(),
              },
              indexerConnection: {
                connected: false,
                state: 'unconfigured',
                label: 'Indexer: Unconfigured',
                detail: 'Network live service is not configured.',
                lastChecked: new Date().toISOString(),
              },
              timeRange,
              endpoints: [],
              agentAlertCounts: {},
              totalAlertsInRange: null,
            } satisfies NetworkLiveApiResponse);
            return;
          }
          const snapshot = await getNetworkLive(rawRange);
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve live network telemetry.',
          });
        }
        return;
      }

      if (pathname === '/api/investigations/evidence') {
        const rawRefs = requestUrl.searchParams.get('refs');
        try {
          const snapshot = getInvestigationEvidence
            ? await getInvestigationEvidence(rawRefs)
            : buildErrorInvestigationEvidenceResponse(
              new WazuhClientError(
                'UNCONFIGURED',
                'Wazuh Indexer investigation evidence service is not configured.',
              ),
              [],
            );
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to retrieve investigation evidence.',
          });
        }
        return;
      }

      if (pathname === '/api/settings/diagnostics') {
        if (!getSystemDiagnostics) {
          writeJsonResponse(res, 503, {
            error: 'System diagnostics service is not configured.',
          });
          return;
        }
        try {
          const snapshot = await getSystemDiagnostics();
          writeJsonResponse(res, 200, snapshot);
        } catch {
          writeJsonResponse(res, 500, {
            error: 'Failed to execute system diagnostics.',
          });
        }
        return;
      }

      writeJsonResponse(res, 404, {
        error: 'Not Found',
      });
    } catch {
      if (!res.headersSent) {
        writeJsonResponse(res, 500, {
          error: 'Internal Server Error.',
        });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  return server;
}
