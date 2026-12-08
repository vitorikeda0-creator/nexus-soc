import { DemoSocProvider } from './demoSocProvider.ts';
import {
  LiveBffSocProvider,
  type LiveBffSocProviderOptions,
} from './liveBffProvider.ts';
import type {
  DemoSocProviderOptions,
  SocDataProvider,
  SocDataProviderMode,
} from './types.ts';

/**
 * Default provider mode for the public portfolio edition.
 * Runs standalone in-browser using the deterministic 30-day Wazuh-schema dataset
 * without requiring BFF, Wazuh VMs, SSH tunnels, or .env credentials.
 * Local live mode remains explicitly selectable via VITE_SOC_DATA_MODE=live.
 */
export const DEFAULT_SOC_DATA_PROVIDER_MODE: SocDataProviderMode = 'demo';

const VALID_PROVIDER_MODES = new Set<SocDataProviderMode>(['live', 'demo']);

/**
 * Explicitly resolves the requested data provider mode.
 * Never silently falls back between 'live' and 'demo'.
 */
export function resolveSocDataProviderMode(
  rawMode?: string | null,
): SocDataProviderMode {
  const normalized = (rawMode ?? '').trim().toLowerCase();
  if (!normalized) {
    return DEFAULT_SOC_DATA_PROVIDER_MODE;
  }
  if (VALID_PROVIDER_MODES.has(normalized as SocDataProviderMode)) {
    return normalized as SocDataProviderMode;
  }
  throw new Error(
    `Invalid VITE_SOC_DATA_MODE "${rawMode}". Expected "live" or "demo".`,
  );
}

/**
 * Reads the configured provider mode from an injected env map or Vite's
 * compile-time `import.meta.env.VITE_SOC_DATA_MODE`.
 */
export function readConfiguredProviderMode(
  env?: Record<string, string | undefined>,
): SocDataProviderMode {
  const raw =
    env !== undefined
      ? env.VITE_SOC_DATA_MODE
      : typeof import.meta !== 'undefined' && import.meta.env
        ? import.meta.env.VITE_SOC_DATA_MODE
        : undefined;
  return resolveSocDataProviderMode(raw);
}

export interface CreateSocDataProviderOptions {
  mode?: SocDataProviderMode;
  env?: Record<string, string | undefined>;
  liveOptions?: LiveBffSocProviderOptions;
  demoOptions?: DemoSocProviderOptions;
}

/**
 * Creates a strictly isolated provider instance for the resolved mode.
 * - 'live' communicates only with the local BFF and never falls back to demo data.
 * - 'demo' operates exclusively in-browser and never contacts BFF or lab addresses.
 */
export function createSocDataProvider(
  options: CreateSocDataProviderOptions = {},
): SocDataProvider {
  const mode = options.mode ?? readConfiguredProviderMode(options.env);
  if (mode === 'demo') {
    return new DemoSocProvider(options.demoOptions);
  }
  return new LiveBffSocProvider(options.liveOptions);
}

let cachedActiveProvider: SocDataProvider | null = null;

export function getActiveSocDataProvider(): SocDataProvider {
  if (!cachedActiveProvider) {
    cachedActiveProvider = createSocDataProvider();
  }
  return cachedActiveProvider;
}

export function setActiveSocDataProviderForTesting(
  provider: SocDataProvider | null,
): void {
  cachedActiveProvider = provider;
}

