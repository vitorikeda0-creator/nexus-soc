import crypto from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { PeerCertificate } from 'node:tls';
import type { WazuhRuntimeConfig } from '../config/env.ts';
import {
  WazuhClientError,
  type WazuhAgentsListResponse,
  type WazuhApiClient,
  type WazuhSummaryStatusResponse,
} from '../types/wazuh.ts';

const JWT_CACHE_TTL_MS = 840_000; // 14 minutes (60s safety margin before Wazuh 15m default)
const MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB cap to protect bounded host RAM

const TLS_ERROR_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'ERR_TLS_HANDSHAKE_TIMEOUT',
  'ERR_TLS_REQUIRED_SERVER_NAME',
  'EPROTO',
]);

const UNREACHABLE_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ECONNRESET',
  'EPIPE',
  'ENOTFOUND',
  'EAI_AGAIN',
]);

export interface HttpTransportResponse {
  statusCode: number;
  body: string;
}

export type HttpTransportFn = (options: {
  url: URL;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
  agent: https.Agent;
  timeoutMs: number;
  servername?: string;
}) => Promise<HttpTransportResponse>;

export interface WazuhIdentityVerificationOptions {
  expectedCertCn?: string;
  expectedCertSha256?: string;
  trustedLeafFingerprint256?: string;
  serviceLabel?: string;
  envPrefix?: string;
  checkDefaultIdentity?: (
    hostname: string,
    cert: PeerCertificate,
  ) => Error | undefined;
}

function normalizeSha256(value: string): string {
  return value.replace(/[:\s]/g, '').toUpperCase();
}

function extractCertificateCommonNames(
  cnValue: unknown,
): string[] {
  if (typeof cnValue === 'string') {
    const trimmed = cnValue.trim();
    return trimmed ? [trimmed] : [];
  }
  if (Array.isArray(cnValue)) {
    return cnValue
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter(Boolean);
  }
  return [];
}

export function verifyWazuhServerIdentity(
  hostname: string,
  cert: PeerCertificate,
  options: WazuhIdentityVerificationOptions,
): Error | undefined {
  const serviceLabel = options.serviceLabel ?? 'Wazuh API';
  const envPrefix = options.envPrefix ?? 'WAZUH';
  const actualFingerprint = cert.fingerprint256
    ? normalizeSha256(cert.fingerprint256)
    : '';

  if (options.expectedCertSha256) {
    const expectedFingerprint = normalizeSha256(options.expectedCertSha256);
    if (!actualFingerprint || actualFingerprint !== expectedFingerprint) {
      return new Error(
        `${serviceLabel} TLS certificate SHA-256 fingerprint does not match ${envPrefix}_EXPECTED_CERT_SHA256.`,
      );
    }
  }

  const subjectCns = extractCertificateCommonNames(cert.subject?.CN);
  const matchesExpectedCn = Boolean(
    options.expectedCertCn && subjectCns.includes(options.expectedCertCn),
  );
  if (options.expectedCertCn && !matchesExpectedCn) {
    return new Error(
      `${serviceLabel} TLS certificate CN does not match ${envPrefix}_EXPECTED_CERT_CN.`,
    );
  }

  const defaultCheck = options.checkDefaultIdentity ?? tls.checkServerIdentity;
  const standardError = defaultCheck(hostname, cert);
  if (!standardError) {
    return undefined;
  }

  if (matchesExpectedCn) {
    return undefined;
  }

  if (
    options.expectedCertSha256 &&
    actualFingerprint === normalizeSha256(options.expectedCertSha256)
  ) {
    return undefined;
  }

  if (
    options.trustedLeafFingerprint256 &&
    actualFingerprint === normalizeSha256(options.trustedLeafFingerprint256)
  ) {
    return undefined;
  }

  return standardError;
}

function extractTransportErrorLeaves(error: unknown): Array<{
  code: string;
  message: string;
}> {
  if (!error || typeof error !== 'object') {
    return [{ code: '', message: String(error || 'Unknown connection error') }];
  }

  const errObj = error as {
    code?: unknown;
    message?: unknown;
    errors?: unknown[];
  };

  if (Array.isArray(errObj.errors) && errObj.errors.length > 0) {
    const nested: Array<{ code: string; message: string }> = [];
    for (const child of errObj.errors) {
      nested.push(...extractTransportErrorLeaves(child));
    }
    if (nested.length > 0) {
      return nested;
    }
  }

  return [
    {
      code: typeof errObj.code === 'string' ? errObj.code : '',
      message:
        typeof errObj.message === 'string' && errObj.message.trim()
          ? errObj.message.trim()
          : 'Unknown connection error',
    },
  ];
}

export function classifyTransportError(
  error: unknown,
  serviceLabel = 'Wazuh API',
): WazuhClientError {
  if (error instanceof WazuhClientError) {
    return error;
  }

  const leaves = extractTransportErrorLeaves(error);
  const firstNonEmpty = leaves.find((l) => l.code || l.message) ?? {
    code: '',
    message: 'Unknown connection error',
  };

  for (const leaf of leaves) {
    if (
      TLS_ERROR_CODES.has(leaf.code) ||
      /certificate|tls|ssl|self-signed|unable to verify|fingerprint|altnames|hostname\/ip does not match/i.test(
        leaf.message,
      )
    ) {
      return new WazuhClientError(
        'TLS_ERROR',
        `TLS verification failed connecting to ${serviceLabel}: ${leaf.message}`,
      );
    }
  }

  for (const leaf of leaves) {
    if (
      UNREACHABLE_ERROR_CODES.has(leaf.code) ||
      /timed out|timeout/i.test(leaf.message)
    ) {
      return new WazuhClientError(
        'UNREACHABLE',
        `${serviceLabel} is unreachable (${leaf.code || 'network error'}): ${leaf.message}`,
      );
    }
  }

  const combinedMessages = leaves
    .map((l) => l.message)
    .filter(Boolean)
    .join('; ');

  return new WazuhClientError(
    'UNREACHABLE',
    `Failed to reach ${serviceLabel}: ${combinedMessages || firstNonEmpty.message}`,
  );
}

export const defaultHttpsTransport: HttpTransportFn = ({
  url,
  method,
  headers,
  body,
  agent,
  timeoutMs,
  servername,
}) => {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishResolve = (val: HttpTransportResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      resolve(val);
    };
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      reject(err);
    };

    const req = https.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : 443,
        path: `${url.pathname}${url.search}`,
        method,
        headers,
        agent,
        timeout: timeoutMs,
        ...(servername ? { servername } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer | string) => {
          const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
          totalBytes += buf.length;
          if (totalBytes > MAX_HTTP_RESPONSE_BYTES) {
            const overflowErr = new Error(
              `Upstream response exceeded ${MAX_HTTP_RESPONSE_BYTES} byte limit`,
            );
            res.destroy(overflowErr);
            req.destroy(overflowErr);
            finishReject(overflowErr);
            return;
          }
          chunks.push(buf);
        });

        res.on('error', (err) => {
          finishReject(err);
        });

        res.on('aborted', () => {
          finishReject(new Error('Upstream HTTP response aborted prematurely'));
        });

        res.on('end', () => {
          finishResolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    const deadlineTimer = setTimeout(() => {
      const err = new Error(`Request timed out after ${timeoutMs}ms`);
      req.destroy(err);
      finishReject(err);
    }, timeoutMs);
    if (typeof deadlineTimer.unref === 'function') {
      deadlineTimer.unref();
    }

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      finishReject(err);
    });

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
};

export interface WazuhClientOptions {
  transport?: HttpTransportFn;
  now?: () => number;
}

export class WazuhClient implements WazuhApiClient {
  private readonly config: WazuhRuntimeConfig;
  private readonly agent: https.Agent;
  private readonly transport: HttpTransportFn;
  private readonly now: () => number;
  private readonly servername: string | undefined;
  private cachedToken: string | null = null;
  private tokenExpiresAt = 0;
  private authPromise: Promise<string> | null = null;

  constructor(config: WazuhRuntimeConfig, options: WazuhClientOptions = {}) {
    this.config = config;
    this.transport = options.transport ?? defaultHttpsTransport;
    this.now = options.now ?? (() => Date.now());

    // RFC 6066 forbids IP literals in TLS SNI; only pass non-IP hostnames as SNI servername.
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
      // Synthetic test PEM fixtures may not parse as full X.509 certificates.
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
          serviceLabel: 'Wazuh API',
          envPrefix: 'WAZUH',
        }),
    });
  }

  destroy(): void {
    this.cachedToken = null;
    this.tokenExpiresAt = 0;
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

  private async authenticate(): Promise<string> {
    if (this.authPromise) {
      return this.authPromise;
    }

    const runAuth = async (): Promise<string> => {
      this.assertTlsVerificationEnabled();

      const authUrl = new URL(
        '/security/user/authenticate?raw=true',
        this.config.apiUrl,
      );
      const basicCredentials = Buffer.from(
        `${this.config.apiUser}:${this.config.apiPassword}`,
        'utf8',
      ).toString('base64');

      let response: HttpTransportResponse;
      try {
        response = await this.transport({
          url: authUrl,
          method: 'POST',
          headers: {
            Authorization: `Basic ${basicCredentials}`,
            Accept: 'text/plain, application/json',
          },
          agent: this.agent,
          timeoutMs: this.config.timeoutMs,
          servername: this.servername,
        });
      } catch (error) {
        throw classifyTransportError(error, 'Wazuh API');
      }

      if (response.statusCode === 401 || response.statusCode === 403) {
        throw new WazuhClientError(
          'AUTH_ERROR',
          `Wazuh API authentication failed (HTTP ${response.statusCode}). Verify API-specific credentials and RBAC permissions.`,
        );
      }

      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw new WazuhClientError(
          'INVALID_RESPONSE',
          `Unexpected HTTP ${response.statusCode} from Wazuh authentication endpoint.`,
        );
      }

      const token = this.extractJwtToken(response.body);
      this.cachedToken = token;
      this.tokenExpiresAt = this.now() + JWT_CACHE_TTL_MS;
      return token;
    };

    this.authPromise = runAuth().finally(() => {
      this.authPromise = null;
    });

    return this.authPromise;
  }

  private extractJwtToken(rawBody: string): string {
    const trimmed = rawBody.trim();
    if (!trimmed) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh authentication endpoint returned an empty token response.',
      );
    }

    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as {
          data?: { token?: unknown };
          error?: number;
        };
        if (typeof parsed.data?.token === 'string' && parsed.data.token.trim()) {
          return parsed.data.token.trim();
        }
      } catch {
        throw new WazuhClientError(
          'INVALID_RESPONSE',
          'Wazuh authentication endpoint returned malformed JSON.',
        );
      }
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Wazuh authentication response did not include a JWT token.',
      );
    }

    return trimmed;
  }

  private async getValidToken(
    forceRefresh = false,
    rejectedToken?: string,
  ): Promise<string> {
    if (
      !forceRefresh &&
      this.cachedToken &&
      this.now() < this.tokenExpiresAt
    ) {
      return this.cachedToken;
    }

    // If a concurrent caller already rotated the token, reuse the new one.
    if (
      forceRefresh &&
      rejectedToken &&
      this.cachedToken &&
      this.cachedToken !== rejectedToken &&
      this.now() < this.tokenExpiresAt
    ) {
      return this.cachedToken;
    }

    return this.authenticate();
  }

  private async requestGetJson<T>(pathAndQuery: string): Promise<T> {
    this.assertTlsVerificationEnabled();

    let token = await this.getValidToken(false);
    let response = await this.executeAuthorizedGet(pathAndQuery, token);

    if (response.statusCode === 401) {
      if (this.cachedToken === token) {
        this.cachedToken = null;
        this.tokenExpiresAt = 0;
      }
      token = await this.getValidToken(true, token);
      response = await this.executeAuthorizedGet(pathAndQuery, token);
    }

    if (response.statusCode === 401 || response.statusCode === 403) {
      throw new WazuhClientError(
        'AUTH_ERROR',
        `Wazuh API denied access to ${pathAndQuery} (HTTP ${response.statusCode}).`,
      );
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        `Wazuh API returned HTTP ${response.statusCode} for ${pathAndQuery}.`,
      );
    }

    try {
      return JSON.parse(response.body) as T;
    } catch {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        `Wazuh API returned invalid JSON for ${pathAndQuery}.`,
      );
    }
  }

  private async executeAuthorizedGet(
    pathAndQuery: string,
    token: string,
  ): Promise<HttpTransportResponse> {
    const targetUrl = new URL(pathAndQuery, this.config.apiUrl);
    try {
      return await this.transport({
        url: targetUrl,
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
        agent: this.agent,
        timeoutMs: this.config.timeoutMs,
        servername: this.servername,
      });
    } catch (error) {
      throw classifyTransportError(error);
    }
  }

  async getAgentsSummaryStatus(): Promise<WazuhSummaryStatusResponse> {
    const payload = await this.requestGetJson<WazuhSummaryStatusResponse>(
      '/agents/summary/status',
    );

    if (
      !payload ||
      payload.error !== 0 ||
      !payload.data?.connection ||
      !payload.data?.configuration
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Unexpected payload shape from GET /agents/summary/status.',
      );
    }

    return payload;
  }

  async getAgentsList(): Promise<WazuhAgentsListResponse> {
    const payload = await this.requestGetJson<WazuhAgentsListResponse>(
      '/agents?select=id,name,status',
    );

    if (
      !payload ||
      payload.error !== 0 ||
      !Array.isArray(payload.data?.affected_items)
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Unexpected payload shape from GET /agents?select=id,name,status.',
      );
    }

    return payload;
  }

  async getAgentsDetailed(): Promise<WazuhAgentsListResponse> {
    const payload =
      await this.requestGetJson<WazuhAgentsListResponse>('/agents');

    if (
      !payload ||
      payload.error !== 0 ||
      !Array.isArray(payload.data?.affected_items)
    ) {
      throw new WazuhClientError(
        'INVALID_RESPONSE',
        'Unexpected payload shape from GET /agents.',
      );
    }

    return payload;
  }
}
