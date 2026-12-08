import crypto from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import {
  assertAuthorizedAlertIndexPattern,
  type WazuhIndexerRuntimeConfig,
} from '../config/env.ts';
import {
  WazuhClientError,
  type WazuhIndexerSearchClient,
  type WazuhIndexerSearchResponse,
} from '../types/wazuh.ts';
import {
  classifyTransportError,
  defaultHttpsTransport,
  verifyWazuhServerIdentity,
  type HttpTransportFn,
  type HttpTransportResponse,
} from './wazuhClient.ts';

export interface WazuhIndexerClientOptions {
  transport?: HttpTransportFn;
}

export class WazuhIndexerClient implements WazuhIndexerSearchClient {
  private readonly config: WazuhIndexerRuntimeConfig;
  private readonly agent: https.Agent;
  private readonly transport: HttpTransportFn;
  private readonly servername: string | undefined;

  constructor(
    config: WazuhIndexerRuntimeConfig,
    options: WazuhIndexerClientOptions = {},
  ) {
    assertAuthorizedAlertIndexPattern(config.indexPattern);
    this.config = config;
    this.transport = options.transport ?? defaultHttpsTransport;

    this.servername =
      config.tlsServername && net.isIP(config.tlsServername) === 0
        ? config.tlsServername
        : undefined;

    let trustedLeafFingerprint256: string | undefined;
    try {
      const parsedCert = new crypto.X509Certificate(config.caCertPem);
      if (!parsedCert.ca) {
        trustedLeafFingerprint256 = parsedCert.fingerprint256;
      }
    } catch {
      // Synthetic PEM fixtures in unit tests may not parse as full X.509 objects.
    }

    this.agent = new https.Agent({
      keepAlive: true,
      maxSockets: 4,
      minVersion: 'TLSv1.2',
      ca: config.caCertPem,
      rejectUnauthorized: true,
      checkServerIdentity: (hostname, cert) =>
        verifyWazuhServerIdentity(hostname, cert, {
          expectedCertCn: config.expectedCertCn,
          expectedCertSha256: config.expectedCertSha256,
          trustedLeafFingerprint256,
          serviceLabel: 'Wazuh Indexer',
          envPrefix: 'WAZUH_INDEXER',
        }),
    });
  }

  destroy(): void {
    this.agent.destroy();
  }

  private assertTlsVerificationEnabled(): void {
    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      throw new WazuhClientError(
        'TLS_ERROR',
        'Global TLS verification bypass (NODE_TLS_REJECT_UNAUTHORIZED=0) is forbidden.',
      );
    }
  }

  async searchAlerts(
    queryBody: Record<string, unknown>,
  ): Promise<WazuhIndexerSearchResponse> {
    this.assertTlsVerificationEnabled();
    assertAuthorizedAlertIndexPattern(this.config.indexPattern);

    const searchUrl = new URL(
      `/${this.config.indexPattern}/_search?ignore_unavailable=true`,
      this.config.indexerUrl,
    );

    const basicCredentials = Buffer.from(
      `${this.config.indexerUser}:${this.config.indexerPassword}`,
      'utf8',
    ).toString('base64');

    const serializedBody = JSON.stringify(queryBody);

    let response: HttpTransportResponse;
    try {
      response = await this.transport({
        url: searchUrl,
        method: 'POST',
        headers: {
          Authorization: `Basic ${basicCredentials}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'Content-Length': String(Buffer.byteLength(serializedBody, 'utf8')),
        },
        body: serializedBody,
        agent: this.agent,
        timeoutMs: this.config.timeoutMs,
        servername: this.servername,
      });
    } catch (error) {
      throw classifyTransportError(error, 'Wazuh Indexer');
    }

    if (response.statusCode === 401 || response.statusCode === 403) {
      throw new WazuhClientError(
        'AUTH_ERROR',
        `Wazuh Indexer authentication or permission check failed (HTTP ${response.statusCode}). Verify WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD.`,
      );
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        `Wazuh Indexer returned HTTP ${response.statusCode} for ${this.config.indexPattern}/_search.`,
      );
    }

    let parsed: WazuhIndexerSearchResponse;
    try {
      parsed = JSON.parse(response.body) as WazuhIndexerSearchResponse;
    } catch {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer returned malformed JSON.',
      );
    }

    this.validateSearchResponseStructure(parsed, queryBody);
    return parsed;
  }

  private validateSearchResponseStructure(
    payload: WazuhIndexerSearchResponse,
    queryBody: Record<string, unknown>,
  ): void {
    if (!payload || typeof payload !== 'object') {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Empty or non-object response from Wazuh Indexer.',
      );
    }

    if (payload.timed_out === true) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer search query timed out internally.',
      );
    }

    if (
      payload._shards &&
      typeof payload._shards.total === 'number' &&
      payload._shards.total > 0 &&
      payload._shards.successful === 0
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'All OpenSearch shards failed during Wazuh Indexer query.',
      );
    }

    if (!Array.isArray(payload.hits?.hits)) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer response is missing hits.hits array.',
      );
    }

    const requestedAggs =
      queryBody.aggs && typeof queryBody.aggs === 'object'
        ? (queryBody.aggs as Record<string, unknown>)
        : null;

    if (
      requestedAggs &&
      'by_severity' in requestedAggs &&
      !Array.isArray(payload.aggregations?.by_severity?.buckets)
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer response is missing aggregations.by_severity.buckets array.',
      );
    }

    if (
      requestedAggs &&
      'alerts_over_time' in requestedAggs &&
      !Array.isArray(payload.aggregations?.alerts_over_time?.buckets)
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer response is missing aggregations.alerts_over_time.buckets array.',
      );
    }

    if (
      requestedAggs &&
      'by_agent' in requestedAggs &&
      !Array.isArray(payload.aggregations?.by_agent?.buckets)
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer response is missing aggregations.by_agent.buckets array.',
      );
    }

    if (
      requestedAggs &&
      'scoped_window' in requestedAggs &&
      (!Array.isArray(
        payload.aggregations?.scoped_window?.filtered?.by_severity?.buckets,
      ) ||
        (!Array.isArray(
          payload.aggregations?.scoped_window?.filtered?.available_agents
            ?.buckets,
        ) &&
          !Array.isArray(
            payload.aggregations?.scoped_window?.time_window_agents
              ?.available_agents?.buckets,
          )))
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh Indexer response is missing scoped_window aggregations.',
      );
    }
  }
}
