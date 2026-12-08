import type { WazuhAgentConnectionStatus } from '../types/soc.ts';

export interface WazuhSummaryStatusResponse {
  error: number;
  data: {
    connection: {
      active: number;
      disconnected: number;
      never_connected: number;
      pending: number;
      total: number;
    };
    configuration: {
      synced: number;
      not_synced: number;
      total: number;
    };
  };
}

export interface WazuhAgentOsRaw {
  name?: string;
  version?: string;
  arch?: string;
  platform?: string;
  build?: string;
  major?: string;
  minor?: string;
  uname?: string;
}

export interface WazuhAgentRawItem {
  id: string;
  name: string;
  status: WazuhAgentConnectionStatus;
  ip?: string;
  registerIP?: string;
  version?: string;
  group?: string[];
  group_config_status?: string;
  lastKeepAlive?: string;
  dateAdd?: string;
  manager?: string;
  node_name?: string;
  configSum?: string;
  mergedSum?: string;
  os?: WazuhAgentOsRaw;
}

export interface WazuhAgentsListResponse {
  error: number;
  data: {
    affected_items: WazuhAgentRawItem[];
    total_affected_items: number;
  };
}

export interface WazuhIndexerHitSource {
  id?: string;
  timestamp?: string;
  '@timestamp'?: string;
  rule?: {
    id?: string | number;
    level?: number;
    description?: string;
    groups?: string[];
    firedtimes?: number;
    mitre?: {
      id?: string[];
      tactic?: string[];
      technique?: string[];
    };
    pci_dss?: string[];
    gdpr?: string[];
    nist_800_53?: string[];
  };
  agent?: {
    id?: string;
    name?: string;
    ip?: string;
  };
  manager?: {
    name?: string;
  };
  decoder?: {
    name?: string;
  };
  location?: string;
  data?: {
    srcip?: string;
    dstip?: string;
    srcuser?: string;
    dstuser?: string;
    win?: {
      system?: {
        eventID?: string | number;
        channel?: string;
        providerName?: string;
        computer?: string;
        severityValue?: string;
      };
      eventdata?: {
        targetUserName?: string;
        subjectUserName?: string;
        ipAddress?: string;
        workstationName?: string;
        logonType?: string;
        processName?: string;
        image?: string;
      };
    };
  };
  syscheck?: {
    path?: string;
    event?: string;
  };
}

export interface WazuhIndexerHit {
  _id: string;
  _index?: string;
  _source?: WazuhIndexerHitSource;
}

export interface WazuhIndexerSeverityBucket {
  key: string;
  from?: number;
  to?: number;
  doc_count: number;
}

export interface WazuhIndexerDateHistogramBucket {
  key_as_string?: string;
  key: number;
  doc_count: number;
}

export interface WazuhIndexerTermsBucket {
  key: string;
  doc_count: number;
}

export interface WazuhIndexerAgentBucket {
  key: string;
  doc_count: number;
  by_severity?: {
    buckets?: WazuhIndexerSeverityBucket[];
  };
}

export interface WazuhIndexerSearchResponse {
  timed_out?: boolean;
  _shards?: {
    total: number;
    successful: number;
    skipped?: number;
    failed: number;
  };
  hits?: {
    total?:
      | number
      | {
          value: number;
          relation?: string;
        };
    hits?: WazuhIndexerHit[];
  };
  aggregations?: {
    by_severity?: {
      buckets?: WazuhIndexerSeverityBucket[];
    };
    alerts_over_time?: {
      buckets?: WazuhIndexerDateHistogramBucket[];
    };
    by_agent?: {
      buckets?: WazuhIndexerAgentBucket[];
    };
    scoped_window?: {
      filtered?: {
        by_severity?: {
          buckets?: WazuhIndexerSeverityBucket[];
        };
        available_agents?: {
          buckets?: WazuhIndexerTermsBucket[];
        };
      };
      time_window_agents?: {
        available_agents?: {
          buckets?: WazuhIndexerTermsBucket[];
        };
      };
    };
  };
}

export type WazuhDatasetOrigin = 'deterministic-demo' | 'anonymized-replay';

export interface WazuhDatasetMetadata {
  schemaVersion: 1;
  id: string;
  origin: WazuhDatasetOrigin;
  label: string;
  description: string;
  generatedAt: string;
  windowDays: number;
}

export interface WazuhDemoDataset {
  metadata: WazuhDatasetMetadata;
  agents: WazuhAgentRawItem[];
  alerts: WazuhIndexerHit[];
}

