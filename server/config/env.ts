import fs from 'node:fs';
import path from 'node:path';
import { WazuhClientError } from '../types/wazuh.ts';

export interface BffServerConfig {
  host: string;
  port: number;
}

export interface WazuhRuntimeConfig {
  apiUrl: string;
  apiUser: string;
  apiPassword: string;
  caCertPath: string;
  caCertPem: string;
  tlsServername?: string;
  expectedCertCn?: string;
  expectedCertSha256?: string;
  timeoutMs: number;
}

export interface WazuhIndexerRuntimeConfig {
  indexerUrl: string;
  indexerUser: string;
  indexerPassword: string;
  caCertPath: string;
  caCertPem: string;
  indexPattern: string;
  tlsServername?: string;
  expectedCertCn?: string;
  expectedCertSha256?: string;
  timeoutMs: number;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const PRIVATE_KEY_EXTENSIONS = ['.key', '.p12', '.pfx'];
const AUTHORIZED_INDEX_PATTERN_REGEX = /^wazuh-alerts-[a-zA-Z0-9*._-]+$/;

export function getFileSignature(filePath: string): string | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const stat = fs.statSync(filePath);
  return `${stat.mtimeMs}:${stat.size}`;
}

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

export function parseDotEnvContent(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const normalized = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;

    const eqIndex = normalized.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }

    const key = normalized.slice(0, eqIndex).trim();
    if (!key || PROTOTYPE_POLLUTION_KEYS.has(key)) {
      continue;
    }

    let value = normalized.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }

    result[key] = value;
  }

  return result;
}

export function loadDotEnvIfPresent(
  envFilePath?: string,
  targetEnv: Record<string, string | undefined> = process.env,
): string | null {
  const targetPath = envFilePath ?? path.resolve(process.cwd(), '.env');
  const signature = getFileSignature(targetPath);
  if (!signature) {
    return null;
  }

  const content = fs.readFileSync(targetPath, 'utf8');
  const parsed = parseDotEnvContent(content);
  for (const [key, value] of Object.entries(parsed)) {
    targetEnv[key] = value;
  }

  return signature;
}

export function loadBffServerConfig(
  env: Record<string, string | undefined> = process.env,
): BffServerConfig {
  const host = (env.BFF_HOST ?? '127.0.0.1').trim() || '127.0.0.1';
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      `BFF_HOST "${host}" is forbidden. Bind strictly to loopback (127.0.0.1 or localhost).`,
    );
  }

  const rawPort = (env.BFF_PORT ?? '3001').trim();
  const port = Number.parseInt(rawPort, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      `Invalid BFF_PORT "${rawPort}". Expected integer between 1 and 65535.`,
    );
  }

  return { host, port };
}

export function assertNoPrivateKeyFile(certPath: string, certContent: string): void {
  const normalizedPath = certPath.trim().toLowerCase();
  if (PRIVATE_KEY_EXTENSIONS.some((ext) => normalizedPath.endsWith(ext))) {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Private key files (.key/.p12/.pfx) must never be loaded by the BFF. Provide only the public CA or API certificate.',
    );
  }

  if (/PRIVATE KEY/i.test(certContent)) {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Certificate file contains a private key block. Provide only the public certificate (.crt/.pem).',
    );
  }

  if (!/-----BEGIN CERTIFICATE-----/.test(certContent)) {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Certificate file at WAZUH_CA_CERT_PATH is not a valid PEM-encoded X.509 certificate.',
    );
  }
}

export function loadWazuhRuntimeConfig(
  env: Record<string, string | undefined> = process.env,
  cwd: string = process.cwd(),
): WazuhRuntimeConfig {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Global TLS verification bypass (NODE_TLS_REJECT_UNAUTHORIZED=0) is forbidden.',
    );
  }

  const apiUrl = (env.WAZUH_API_URL ?? '').trim();
  const apiUser = (env.WAZUH_API_USER ?? '').trim();
  const apiPassword = env.WAZUH_API_PASSWORD ?? '';
  const rawCaCertPath = (env.WAZUH_CA_CERT_PATH ?? '').trim();

  const missing: string[] = [];
  if (!apiUrl) missing.push('WAZUH_API_URL');
  if (!apiUser) missing.push('WAZUH_API_USER');
  if (!apiPassword) missing.push('WAZUH_API_PASSWORD');
  if (!rawCaCertPath) missing.push('WAZUH_CA_CERT_PATH');

  if (missing.length > 0) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      `Missing required Wazuh BFF configuration: ${missing.join(', ')}.`,
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(apiUrl);
  } catch {
    throw new WazuhClientError(
      'UNCONFIGURED',
      'WAZUH_API_URL is not a valid URL.',
    );
  }

  if (parsedUrl.protocol !== 'https:') {
    throw new WazuhClientError(
      'TLS_ERROR',
      'WAZUH_API_URL must use HTTPS for Wazuh REST API communication.',
    );
  }

  const resolvedCertPath = path.isAbsolute(rawCaCertPath)
    ? rawCaCertPath
    : path.resolve(cwd, rawCaCertPath);

  if (PRIVATE_KEY_EXTENSIONS.some((ext) => resolvedCertPath.toLowerCase().endsWith(ext))) {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Private key files (.key/.p12/.pfx) must never be loaded by the BFF. Provide only the public CA or API certificate.',
    );
  }

  if (!fs.existsSync(resolvedCertPath)) {
    throw new WazuhClientError(
      'TLS_ERROR',
      `Public TLS certificate not found at WAZUH_CA_CERT_PATH (${rawCaCertPath}).`,
    );
  }

  const caCertPem = fs.readFileSync(resolvedCertPath, 'utf8');
  assertNoPrivateKeyFile(resolvedCertPath, caCertPem);

  const rawTimeout = (env.WAZUH_REQUEST_TIMEOUT_MS ?? '5000').trim();
  const timeoutMs = Number.parseInt(rawTimeout, 10);
  if (!Number.isFinite(timeoutMs) || timeoutMs < 500 || timeoutMs > 60000) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      'WAZUH_REQUEST_TIMEOUT_MS must be between 500 and 60000 ms.',
    );
  }

  const tlsServername = (env.WAZUH_TLS_SERVERNAME ?? '').trim() || undefined;
  const expectedCertCn = (env.WAZUH_EXPECTED_CERT_CN ?? '').trim() || undefined;
  const expectedCertSha256 =
    (env.WAZUH_EXPECTED_CERT_SHA256 ?? '').trim() || undefined;

  return {
    apiUrl: apiUrl.replace(/\/+$/, ''),
    apiUser,
    apiPassword,
    caCertPath: resolvedCertPath,
    caCertPem,
    tlsServername,
    expectedCertCn,
    expectedCertSha256,
    timeoutMs,
  };
}

export function assertAuthorizedAlertIndexPattern(indexPattern: string): void {
  const trimmed = indexPattern.trim();
  if (
    !trimmed ||
    trimmed.includes('..') ||
    !AUTHORIZED_INDEX_PATTERN_REGEX.test(trimmed)
  ) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      `Unauthorized WAZUH_INDEXER_INDEX_PATTERN "${indexPattern}". Queries are restricted to wazuh-alerts-*.`,
    );
  }
}

export function loadWazuhIndexerRuntimeConfig(
  env: Record<string, string | undefined> = process.env,
  cwd: string = process.cwd(),
): WazuhIndexerRuntimeConfig {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Global TLS verification bypass (NODE_TLS_REJECT_UNAUTHORIZED=0) is forbidden.',
    );
  }

  const indexerUrl = (env.WAZUH_INDEXER_URL ?? '').trim();
  const indexerUser = (env.WAZUH_INDEXER_USER ?? '').trim();
  const indexerPassword = env.WAZUH_INDEXER_PASSWORD ?? '';
  const rawCaCertPath = (env.WAZUH_INDEXER_CA_CERT_PATH ?? '').trim();

  const missing: string[] = [];
  if (!indexerUrl) missing.push('WAZUH_INDEXER_URL');
  if (!indexerUser) missing.push('WAZUH_INDEXER_USER');
  if (!indexerPassword) missing.push('WAZUH_INDEXER_PASSWORD');
  if (!rawCaCertPath) missing.push('WAZUH_INDEXER_CA_CERT_PATH');

  if (missing.length > 0) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      `Missing required Wazuh Indexer configuration: ${missing.join(', ')}.`,
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(indexerUrl);
  } catch {
    throw new WazuhClientError(
      'UNCONFIGURED',
      'WAZUH_INDEXER_URL is not a valid URL.',
    );
  }

  if (parsedUrl.protocol !== 'https:') {
    throw new WazuhClientError(
      'TLS_ERROR',
      'WAZUH_INDEXER_URL must use HTTPS for Wazuh Indexer communication.',
    );
  }

  const indexPattern =
    (env.WAZUH_INDEXER_INDEX_PATTERN ?? 'wazuh-alerts-*').trim() ||
    'wazuh-alerts-*';
  assertAuthorizedAlertIndexPattern(indexPattern);

  const resolvedCertPath = path.isAbsolute(rawCaCertPath)
    ? rawCaCertPath
    : path.resolve(cwd, rawCaCertPath);

  if (
    PRIVATE_KEY_EXTENSIONS.some((ext) =>
      resolvedCertPath.toLowerCase().endsWith(ext),
    )
  ) {
    throw new WazuhClientError(
      'TLS_ERROR',
      'Private key files (.key/.p12/.pfx) must never be loaded by the BFF. Provide only the public CA or Indexer certificate.',
    );
  }

  if (!fs.existsSync(resolvedCertPath)) {
    throw new WazuhClientError(
      'TLS_ERROR',
      `Public TLS CA certificate not found at WAZUH_INDEXER_CA_CERT_PATH (${rawCaCertPath}).`,
    );
  }

  const caCertPem = fs.readFileSync(resolvedCertPath, 'utf8');
  assertNoPrivateKeyFile(resolvedCertPath, caCertPem);

  const rawTimeout = (env.WAZUH_INDEXER_REQUEST_TIMEOUT_MS ?? '8000').trim();
  const timeoutMs = Number.parseInt(rawTimeout, 10);
  if (!Number.isFinite(timeoutMs) || timeoutMs < 500 || timeoutMs > 60000) {
    throw new WazuhClientError(
      'UNCONFIGURED',
      'WAZUH_INDEXER_REQUEST_TIMEOUT_MS must be between 500 and 60000 ms.',
    );
  }

  const tlsServername =
    (env.WAZUH_INDEXER_TLS_SERVERNAME ?? '').trim() || undefined;
  const expectedCertCn =
    (env.WAZUH_INDEXER_EXPECTED_CERT_CN ?? '').trim() || undefined;
  const expectedCertSha256 =
    (env.WAZUH_INDEXER_EXPECTED_CERT_SHA256 ?? '').trim() || undefined;

  return {
    indexerUrl: indexerUrl.replace(/\/+$/, ''),
    indexerUser,
    indexerPassword,
    caCertPath: resolvedCertPath,
    caCertPem,
    indexPattern,
    tlsServername,
    expectedCertCn,
    expectedCertSha256,
    timeoutMs,
  };
}
