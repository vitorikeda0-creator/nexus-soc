import type {
  WazuhAgentRawItem,
  WazuhDemoDataset,
  WazuhIndexerHit,
  WazuhIndexerHitSource,
} from '../domain/wazuhTypes.ts';
import { validateWazuhDemoDataset } from '../domain/wazuhValidation.ts';
import type { StorageLike } from '../utils/investigationStorage.ts';
import { resolvePersistedDemoReferenceTime } from './demoStateStorage.ts';
import {
  DEMO_AD_DOMAIN,
  DEMO_CLUSTER_NODE,
  DEMO_LAB_ACCOUNTS,
  DEMO_LAB_HOST_PROFILES,
  DEMO_MANAGER_NAME,
  DEMO_RULE_CATALOG,
  DEMO_WAZUH_VERSION,
  type DemoLabHostProfile,
  type VerifiedWazuhRuleSpec,
} from './ruleCatalog.ts';

/**
 * Fixed seed ensuring 100% deterministic generation across browser sessions
 * and Node.js unit tests.
 */
export const DEMO_DATASET_SEED = 20261118;
export const DEMO_DATASET_ID = 'nexus-soc-lab-demo-30d-v1';
export const DEMO_WINDOW_DAYS = 30;
export const DEFAULT_DEMO_REFERENCE_TIME_ISO = '2026-11-18T15:00:00.000Z';

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/**
 * Stable document IDs for Scenario A (Investigation Case 01 — NEXUS-WIN02)
 * and Scenario B (Investigation Case 02 — NEXUS-WS01).
 */
export const DEMO_SCENARIO_ALERT_IDS = {
  case01Failures: [
    'demo-inv1-auth-01',
    'demo-inv1-auth-02',
    'demo-inv1-auth-03',
    'demo-inv1-auth-04',
    'demo-inv1-auth-05',
    'demo-inv1-auth-06',
    'demo-inv1-auth-07',
    'demo-inv1-auth-08',
  ] as const,
  case01Burst: 'demo-inv1-burst-09' as const,
  case01FollowupLogon: 'demo-inv1-logon-10' as const,
  case02AdminLogon: 'demo-inv2-ad-logon-01' as const,
  case02AccountCreate: 'demo-inv2-ad-create-02' as const,
  case02AccountModify: 'demo-inv2-ad-modify-03' as const,
  case02AdminLogoff: 'demo-inv2-ad-logoff-04' as const,
} as const;

/**
 * Mulberry32 deterministic 32-bit PRNG (zero external dependencies).
 */
function createSeededPrng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function formatWazuhIndexName(isoTimestamp: string): string {
  const datePart = isoTimestamp.slice(0, 10).replace(/-/g, '.');
  return `wazuh-alerts-4.x-${datePart}`;
}

function buildDemoAgents(referenceMs: number): WazuhAgentRawItem[] {
  const managerDateAdd = new Date(referenceMs - 45 * DAY_MS).toISOString();

  const managerItem: WazuhAgentRawItem = {
    id: '000',
    name: DEMO_MANAGER_NAME,
    status: 'active',
    ip: '127.0.0.1',
    registerIP: '127.0.0.1',
    version: DEMO_WAZUH_VERSION,
    group_config_status: 'synced',
    lastKeepAlive: '9999-12-31T23:59:59+00:00',
    dateAdd: managerDateAdd,
    manager: DEMO_MANAGER_NAME,
    node_name: DEMO_CLUSTER_NODE,
    os: {
      name: 'Amazon Linux',
      version: '2023',
      arch: 'x86_64',
      platform: 'amzn',
    },
  };

  const monitoredItems: WazuhAgentRawItem[] = DEMO_LAB_HOST_PROFILES.map(
    (host) => ({
      id: host.id,
      name: host.name,
      status: 'active',
      ip: host.ip,
      registerIP: 'any',
      version: DEMO_WAZUH_VERSION,
      group: ['default'],
      group_config_status: 'synced',
      lastKeepAlive: new Date(
        referenceMs - host.keepAliveOffsetSeconds * 1000,
      ).toISOString(),
      dateAdd: new Date(
        referenceMs - host.dateAddOffsetDays * DAY_MS,
      ).toISOString(),
      manager: DEMO_MANAGER_NAME,
      node_name: DEMO_CLUSTER_NODE,
      configSum: 'ab73af41699f13fdd81903b5f23d8d00',
      mergedSum: 'e7c5c4c31c37ff20e25ba7c05c17a7e9',
      os: { ...host.os },
    }),
  );

  return [managerItem, ...monitoredItems];
}

interface BuildHitParams {
  docId: string;
  alertSequence: number;
  timestampMs: number;
  rule: VerifiedWazuhRuleSpec;
  agent: {
    id: string;
    name: string;
    ip: string;
    fqdn?: string;
  };
  firedTimes?: number;
  eventData?: {
    subjectUserName?: string;
    targetUserName?: string;
    ipAddress?: string;
    workstationName?: string;
    logonType?: string;
    processName?: string;
  };
}

function buildWazuhHit(params: BuildHitParams): WazuhIndexerHit {
  const isoTs = new Date(params.timestampMs).toISOString();
  const epochSeconds = Math.floor(params.timestampMs / 1000);
  const wazuhAlertId = `${epochSeconds}.${String(params.alertSequence).padStart(5, '0')}`;

  const rulePayload: NonNullable<WazuhIndexerHitSource['rule']> = {
    id: params.rule.ruleId,
    level: params.rule.level,
    description: params.rule.description,
    groups: [...params.rule.groups],
    ...(params.firedTimes !== undefined
      ? { firedtimes: params.firedTimes }
      : {}),
    ...(params.rule.mitre
      ? {
          mitre: {
            id: [...params.rule.mitre.id],
            tactic: [...params.rule.mitre.tactic],
            technique: [...params.rule.mitre.technique],
          },
        }
      : {}),
    ...(params.rule.pci_dss ? { pci_dss: [...params.rule.pci_dss] } : {}),
    ...(params.rule.gdpr ? { gdpr: [...params.rule.gdpr] } : {}),
    ...(params.rule.nist_800_53
      ? { nist_800_53: [...params.rule.nist_800_53] }
      : {}),
  };

  const source: WazuhIndexerHitSource = {
    id: wazuhAlertId,
    timestamp: isoTs,
    '@timestamp': isoTs,
    rule: rulePayload,
    agent: {
      id: params.agent.id,
      name: params.agent.name,
      ip: params.agent.ip,
    },
    manager: {
      name: DEMO_MANAGER_NAME,
    },
    decoder: {
      name: params.rule.decoder,
    },
    location: params.rule.location,
  };

  if (params.rule.decoder === 'windows_eventchannel') {
    source.data = {
      ...(params.eventData?.ipAddress
        ? { srcip: params.eventData.ipAddress }
        : {}),
      ...(params.eventData?.targetUserName
        ? { dstuser: params.eventData.targetUserName }
        : {}),
      win: {
        system: {
          eventID: params.rule.windowsEventId,
          channel: params.rule.windowsChannel,
          providerName: params.rule.windowsProvider,
          computer:
            params.agent.fqdn ?? `${params.agent.name}.${DEMO_AD_DOMAIN}`,
          severityValue: params.rule.windowsSeverity,
        },
        ...(params.eventData ? { eventdata: { ...params.eventData } } : {}),
      },
    };
  }

  return {
    _id: params.docId,
    _index: formatWazuhIndexName(isoTs),
    _source: source,
  };
}

function getHostById(id: '001' | '002' | '003'): DemoLabHostProfile {
  const found = DEMO_LAB_HOST_PROFILES.find((h) => h.id === id);
  if (!found) {
    throw new Error(`Missing demo host profile for agent ${id}`);
  }
  return found;
}

export interface GenerateDemoDatasetOptions {
  referenceTime?: Date;
  seed?: number;
}

/**
 * Deterministically builds a 30-day Wazuh-compatible demonstration dataset
 * representing the NEXUS SOC three-host Windows lab plus internal manager #000.
 *
 * Identical `(seed, referenceTime)` inputs always produce byte-identical data.
 */
export function generateDemoDataset(
  options: GenerateDemoDatasetOptions = {},
): WazuhDemoDataset {
  const referenceDate = options.referenceTime
    ? new Date(options.referenceTime.getTime())
    : new Date(DEFAULT_DEMO_REFERENCE_TIME_ISO);
  const referenceMs = referenceDate.getTime();
  const seed = options.seed ?? DEMO_DATASET_SEED;
  const rng = createSeededPrng(seed);

  const win01 = getHostById('001');
  const ws01 = getHostById('002');
  const win02 = getHostById('003');

  const hits: WazuhIndexerHit[] = [];
  let seq = 10001;

  // ---------------------------------------------------------------------------
  // 1. Internal Manager (#000) events across 24h / 7d / 30d
  //    Proves operational modules strictly exclude agent.id === '000'.
  // ---------------------------------------------------------------------------
  const managerOffsetsMs = [
    5 * HOUR_MS + 12 * MINUTE_MS,
    2 * DAY_MS + 7 * HOUR_MS,
    5 * DAY_MS + 3 * HOUR_MS,
    11 * DAY_MS + 9 * HOUR_MS,
    19 * DAY_MS + 4 * HOUR_MS,
    27 * DAY_MS + 14 * HOUR_MS,
  ];

  managerOffsetsMs.forEach((offsetMs, idx) => {
    hits.push(
      buildWazuhHit({
        docId: `demo-mgr-000-${String(idx + 1).padStart(2, '0')}`,
        alertSequence: seq++,
        timestampMs: referenceMs - offsetMs,
        rule: DEMO_RULE_CATALOG.managerStarted,
        agent: {
          id: '000',
          name: DEMO_MANAGER_NAME,
          ip: '127.0.0.1',
        },
        firedTimes: idx + 1,
      }),
    );
  });

  // ---------------------------------------------------------------------------
  // 2. Scenario A — Investigation Case 01 (NEXUS-WIN02, within last 24h)
  //    Consecutive Windows 4625 failures (Rule 60122) + correlated Rule 60204
  //    (High, level 10, MITRE T1110) followed by normal user logon (Rule 60106).
  // ---------------------------------------------------------------------------
  const case01StartMs = referenceMs - (3 * HOUR_MS + 42 * MINUTE_MS);
  const case01Targets = [
    DEMO_LAB_ACCOUNTS.workstation02,
    DEMO_LAB_ACCOUNTS.workstation02,
    DEMO_LAB_ACCOUNTS.domainAdmin,
    DEMO_LAB_ACCOUNTS.workstation02,
    DEMO_LAB_ACCOUNTS.helpdesk,
    DEMO_LAB_ACCOUNTS.workstation02,
    DEMO_LAB_ACCOUNTS.domainAdmin,
    DEMO_LAB_ACCOUNTS.workstation02,
  ];

  DEMO_SCENARIO_ALERT_IDS.case01Failures.forEach((docId, idx) => {
    hits.push(
      buildWazuhHit({
        docId,
        alertSequence: seq++,
        timestampMs: case01StartMs + idx * 14 * 1000,
        rule: DEMO_RULE_CATALOG.windowsLogonFailure,
        agent: win02,
        firedTimes: idx + 1,
        eventData: {
          subjectUserName: DEMO_LAB_ACCOUNTS.system,
          targetUserName: case01Targets[idx],
          ipAddress: win01.ip,
          workstationName: win02.name,
          logonType: '3',
        },
      }),
    );
  });

  // Correlated Rule 60204 triggered immediately on the 8th Rule 60122 failure
  // within the official 120s correlation window (0s..98s -> correlated at 99s)
  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case01Burst,
      alertSequence: seq++,
      timestampMs: case01StartMs + 7 * 14 * 1000 + 1000,
      rule: DEMO_RULE_CATALOG.multipleLogonFailures,
      agent: win02,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.system,
        targetUserName: DEMO_LAB_ACCOUNTS.workstation02,
        ipAddress: win01.ip,
        workstationName: win02.name,
        logonType: '3',
      },
    }),
  );

  // Subsequent normal interactive logon by wks.user02 (no compromise concluded)
  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case01FollowupLogon,
      alertSequence: seq++,
      timestampMs: case01StartMs + 19 * MINUTE_MS,
      rule: DEMO_RULE_CATALOG.windowsLogonSuccess,
      agent: win02,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.system,
        targetUserName: DEMO_LAB_ACCOUNTS.workstation02,
        ipAddress: win02.ip,
        workstationName: win02.name,
        logonType: '2',
      },
    }),
  );

  // ---------------------------------------------------------------------------
  // 3. Scenario B — Investigation Case 02 (NEXUS-WS01, within last 7d)
  //    Authorized AD account provisioning & modification during lab maintenance:
  //    60106 (4624) -> 60109 (4720) -> 60110 (4738) -> 60137 (4634).
  // ---------------------------------------------------------------------------
  const case02StartMs = referenceMs - (2 * DAY_MS + 4 * HOUR_MS + 15 * MINUTE_MS);

  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case02AdminLogon,
      alertSequence: seq++,
      timestampMs: case02StartMs,
      rule: DEMO_RULE_CATALOG.windowsLogonSuccess,
      agent: ws01,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.system,
        targetUserName: DEMO_LAB_ACCOUNTS.domainAdmin,
        ipAddress: win01.ip,
        workstationName: ws01.name,
        logonType: '10',
      },
    }),
  );

  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case02AccountCreate,
      alertSequence: seq++,
      timestampMs: case02StartMs + 4 * MINUTE_MS + 18 * 1000,
      rule: DEMO_RULE_CATALOG.userAccountCreated,
      agent: ws01,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.domainAdmin,
        targetUserName: DEMO_LAB_ACCOUNTS.auditService,
        workstationName: ws01.name,
      },
    }),
  );

  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case02AccountModify,
      alertSequence: seq++,
      timestampMs: case02StartMs + 5 * MINUTE_MS + 42 * 1000,
      rule: DEMO_RULE_CATALOG.userAccountChanged,
      agent: ws01,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.domainAdmin,
        targetUserName: DEMO_LAB_ACCOUNTS.auditService,
        workstationName: ws01.name,
      },
    }),
  );

  hits.push(
    buildWazuhHit({
      docId: DEMO_SCENARIO_ALERT_IDS.case02AdminLogoff,
      alertSequence: seq++,
      timestampMs: case02StartMs + 14 * MINUTE_MS + 5 * 1000,
      rule: DEMO_RULE_CATALOG.windowsUserLogoff,
      agent: ws01,
      firedTimes: 1,
      eventData: {
        subjectUserName: DEMO_LAB_ACCOUNTS.domainAdmin,
        targetUserName: DEMO_LAB_ACCOUNTS.domainAdmin,
        workstationName: ws01.name,
        logonType: '10',
      },
    }),
  );

  // ---------------------------------------------------------------------------
  // 4. Deterministic 30-day Operational Baseline (Days 0..29)
  //    Small-lab telemetry: predominantly Low operational activity, modest
  //    Medium attention events, and rare verified High administrative changes.
  // ---------------------------------------------------------------------------
  const hostCycle: readonly DemoLabHostProfile[] = [ws01, win01, win02, ws01];
  let baselineCounter = 1;

  // 4a. Day 0 (last 24h) — ensures plausible coverage across all 8 3-hour buckets
  const day0BucketPlan = [3, 2, 2, 3, 4, 3, 4, 3]; // 24 baseline events in 24h
  for (let bucketIdx = 0; bucketIdx < day0BucketPlan.length; bucketIdx++) {
    const count = day0BucketPlan[bucketIdx];
    const bucketStartMs = referenceMs - DAY_MS + bucketIdx * 3 * HOUR_MS;

    for (let j = 0; j < count; j++) {
      const minuteJitter = Math.floor(rng() * 145) + 12; // inside 3h bucket
      const eventMs = Math.min(
        referenceMs - 2 * MINUTE_MS,
        Math.max(referenceMs - DAY_MS + 5 * MINUTE_MS, bucketStartMs + minuteJitter * MINUTE_MS),
      );
      const host = hostCycle[(bucketIdx + j) % hostCycle.length];

      let rule: VerifiedWazuhRuleSpec = DEMO_RULE_CATALOG.windowsLogonSuccess;
      let logonType: string | undefined = host.id === '002' ? '3' : '2';
      let targetUser: string = host.primaryUser;

      if (bucketIdx === 1 && j === 0) {
        rule = DEMO_RULE_CATALOG.agentStarted;
        logonType = undefined;
      } else if (bucketIdx === 4 && j === 2) {
        rule = DEMO_RULE_CATALOG.windowsApplicationError;
        logonType = undefined;
      } else if (bucketIdx === 6 && j === 1) {
        rule = DEMO_RULE_CATALOG.windowsLogonFailure;
        targetUser = DEMO_LAB_ACCOUNTS.workstation01;
        logonType = '2';
      } else if ((bucketIdx + j) % 3 === 2) {
        rule = DEMO_RULE_CATALOG.windowsUserLogoff;
      } else if (host.id === '002' && j === 0) {
        targetUser = DEMO_LAB_ACCOUNTS.backupService;
      }

      hits.push(
        buildWazuhHit({
          docId: `demo-evt-${String(baselineCounter++).padStart(4, '0')}`,
          alertSequence: seq++,
          timestampMs: eventMs,
          rule,
          agent: host,
          firedTimes: (j % 4) + 1,
          eventData:
            rule.decoder === 'windows_eventchannel'
              ? {
                  subjectUserName: DEMO_LAB_ACCOUNTS.system,
                  targetUserName: targetUser,
                  ipAddress: host.ip,
                  workstationName: host.name,
                  ...(logonType ? { logonType } : {}),
                }
              : undefined,
        }),
      );
    }
  }

  // 4b. Days 1..29 — plausible daily activity across 7d and 30d rolling windows
  for (let daysAgo = 1; daysAgo < DEMO_WINDOW_DAYS; daysAgo++) {
    const dayStartMs = referenceMs - (daysAgo + 1) * DAY_MS;
    const isRecentWeek = daysAgo < 7;
    const eventsThisDay = isRecentWeek
      ? 11 + Math.floor(rng() * 5) // 11–15 events/day in last 7d
      : 7 + Math.floor(rng() * 5); // 7–11 events/day in days 8–30

    for (let j = 0; j < eventsThisDay; j++) {
      const offsetWithinDayMs = Math.floor(
        (0.05 + rng() * 0.9) * DAY_MS,
      );
      const eventMs = Math.max(
        referenceMs - DEMO_WINDOW_DAYS * DAY_MS + 5 * MINUTE_MS,
        dayStartMs + offsetWithinDayMs,
      );

      // Weight host distribution realistically: Domain Controller WS01 sees ~42%
      const hostRoll = rng();
      const host =
        hostRoll < 0.42 ? ws01 : hostRoll < 0.72 ? win01 : win02;

      const eventRoll = rng();
      let rule: VerifiedWazuhRuleSpec;
      let subjectUser: string = DEMO_LAB_ACCOUNTS.system;
      let targetUser: string = host.primaryUser;
      let logonType: string | undefined;

      if (daysAgo === 14 && j === 2) {
        // One additional verified AD maintenance account change in the 30d window
        rule = DEMO_RULE_CATALOG.userAccountChanged;
        subjectUser = DEMO_LAB_ACCOUNTS.domainAdmin;
        targetUser = DEMO_LAB_ACCOUNTS.backupService;
      } else if (eventRoll < 0.46) {
        rule = DEMO_RULE_CATALOG.windowsLogonSuccess;
        logonType = host.id === '002' ? '3' : '2';
        if (host.id === '002' && rng() < 0.4) {
          targetUser = DEMO_LAB_ACCOUNTS.backupService;
        }
      } else if (eventRoll < 0.77) {
        rule = DEMO_RULE_CATALOG.windowsUserLogoff;
        logonType = host.id === '002' ? '3' : '2';
      } else if (eventRoll < 0.83) {
        rule = DEMO_RULE_CATALOG.agentStarted;
      } else if (eventRoll < 0.86) {
        rule = DEMO_RULE_CATALOG.newWindowsServiceCreated;
        subjectUser = DEMO_LAB_ACCOUNTS.domainAdmin;
      } else if (eventRoll < 0.93) {
        rule = DEMO_RULE_CATALOG.windowsLogonFailure;
        logonType = host.id === '002' ? '3' : '2';
        targetUser =
          host.id === '002' ? DEMO_LAB_ACCOUNTS.helpdesk : host.primaryUser;
      } else if (eventRoll < 0.97) {
        rule = DEMO_RULE_CATALOG.windowsApplicationError;
      } else {
        rule = DEMO_RULE_CATALOG.windowsSystemError;
      }

      const targetHost = daysAgo === 14 && j === 2 ? ws01 : host;

      hits.push(
        buildWazuhHit({
          docId: `demo-evt-${String(baselineCounter++).padStart(4, '0')}`,
          alertSequence: seq++,
          timestampMs: eventMs,
          rule,
          agent: targetHost,
          firedTimes: Math.floor(rng() * 6) + 1,
          eventData:
            rule.decoder === 'windows_eventchannel'
              ? {
                  subjectUserName: subjectUser,
                  targetUserName: targetUser,
                  ipAddress: targetHost.ip,
                  workstationName: targetHost.name,
                  ...(logonType ? { logonType } : {}),
                }
              : undefined,
        }),
      );
    }
  }

  // Sort deterministically newest-first by timestamp then document ID
  hits.sort((a, b) => {
    const aMs = Date.parse(a._source?.timestamp ?? '');
    const bMs = Date.parse(b._source?.timestamp ?? '');
    if (aMs !== bMs) {
      return bMs - aMs;
    }
    return b._id.localeCompare(a._id);
  });

  const dataset: WazuhDemoDataset = {
    metadata: {
      schemaVersion: 1,
      id: DEMO_DATASET_ID,
      origin: 'deterministic-demo',
      label: 'NEXUS Lab 30d Deterministic Snapshot',
      description:
        'Deterministic 30-day demonstration dataset modeled after the NEXUS SOC three-host Windows VirtualBox lab (NEXUS-WIN01, NEXUS-WS01, NEXUS-WIN02) using verified Wazuh EventChannel and OSSEC rules.',
      generatedAt: referenceDate.toISOString(),
      windowDays: DEMO_WINDOW_DAYS,
    },
    agents: buildDemoAgents(referenceMs),
    alerts: hits,
  };

  const validation = validateWazuhDemoDataset(dataset);
  if (!validation.valid) {
    throw new Error(
      `Generated demo dataset failed schema validation: ${validation.errors.join('; ')}`,
    );
  }

  return dataset;
}

let cachedSessionDataset: WazuhDemoDataset | null = null;
let cachedSessionReferenceDate: Date | null = null;

/**
 * Returns a deterministic dataset anchored to a versioned persisted reference
 * timestamp (`nexus_soc_demo_state_v1`) when running in the browser, keeping
 * alert IDs, timestamps, charts, and investigation references 100% stable across
 * navigation and page reloads.
 */
export function getSessionDemoDataset(
  referenceTime?: Date,
  storage?: StorageLike | null,
): {
  dataset: WazuhDemoDataset;
  referenceTime: Date;
} {
  if (storage !== undefined) {
    const clock = referenceTime
      ? () => new Date(referenceTime.getTime())
      : undefined;
    const persistedRef = resolvePersistedDemoReferenceTime(storage, clock);
    return {
      dataset: generateDemoDataset({ referenceTime: persistedRef }),
      referenceTime: persistedRef,
    };
  }

  if (referenceTime) {
    const frozen = new Date(referenceTime.getTime());
    return {
      dataset: generateDemoDataset({ referenceTime: frozen }),
      referenceTime: frozen,
    };
  }

  if (!cachedSessionDataset || !cachedSessionReferenceDate) {
    cachedSessionReferenceDate = resolvePersistedDemoReferenceTime();
    cachedSessionDataset = generateDemoDataset({
      referenceTime: cachedSessionReferenceDate,
    });
  }

  return {
    dataset: cachedSessionDataset,
    referenceTime: cachedSessionReferenceDate,
  };
}

export function resetSessionDemoDatasetForTesting(): void {
  cachedSessionDataset = null;
  cachedSessionReferenceDate = null;
}

