import type {
  WazuhAgentsListResponse,
  WazuhIndexerSearchResponse,
  WazuhSummaryStatusResponse,
} from '../../types/wazuh.ts';

export const THREE_ACTIVE_AGENTS_SUMMARY: WazuhSummaryStatusResponse = {
  error: 0,
  data: {
    connection: {
      active: 3,
      disconnected: 0,
      never_connected: 0,
      pending: 0,
      total: 3,
    },
    configuration: {
      synced: 3,
      not_synced: 0,
      total: 3,
    },
  },
};

export const THREE_ACTIVE_AGENTS_LIST: WazuhAgentsListResponse = {
  error: 0,
  data: {
    affected_items: [
      { id: '000', name: 'wazuh-server', status: 'active' },
      { id: '001', name: 'NEXUS-WIN01', status: 'active' },
      { id: '002', name: 'NEXUS-WS01', status: 'active' },
      { id: '003', name: 'NEXUS-WIN02', status: 'active' },
    ],
    total_affected_items: 4,
  },
};

export const PARTIAL_DISCONNECTED_SUMMARY: WazuhSummaryStatusResponse = {
  error: 0,
  data: {
    connection: {
      active: 2,
      disconnected: 1,
      never_connected: 0,
      pending: 0,
      total: 3,
    },
    configuration: {
      synced: 2,
      not_synced: 1,
      total: 3,
    },
  },
};

export const PARTIAL_DISCONNECTED_AGENTS_LIST: WazuhAgentsListResponse = {
  error: 0,
  data: {
    affected_items: [
      { id: '001', name: 'NEXUS-WIN01', status: 'active' },
      { id: '002', name: 'NEXUS-WS01', status: 'active' },
      { id: '003', name: 'NEXUS-WIN02', status: 'disconnected' },
    ],
    total_affected_items: 3,
  },
};

export const ZERO_AGENTS_SUMMARY: WazuhSummaryStatusResponse = {
  error: 0,
  data: {
    connection: {
      active: 0,
      disconnected: 0,
      never_connected: 0,
      pending: 0,
      total: 0,
    },
    configuration: {
      synced: 0,
      not_synced: 0,
      total: 0,
    },
  },
};

export const ZERO_AGENTS_LIST: WazuhAgentsListResponse = {
  error: 0,
  data: {
    affected_items: [{ id: '000', name: 'wazuh-server', status: 'active' }],
    total_affected_items: 1,
  },
};

export const SAMPLE_INDEXER_ALERTS_SEARCH_RESPONSE: WazuhIndexerSearchResponse =
  {
    timed_out: false,
    hits: {
      total: {
        value: 4265,
        relation: 'eq',
      },
      hits: [
        {
          _id: 'hit-1',
          _source: {
            id: '1763384100.10001',
            timestamp: '2026-11-17T12:55:00.000+0000',
            rule: {
              id: '60204',
              level: 13,
              description: 'Multiple Windows Administrador logon failures',
            },
            agent: {
              id: '002',
              name: 'NEXUS-WS01',
            },
          },
        },
        {
          _id: 'hit-2',
          _source: {
            id: '1763383800.10002',
            timestamp: '2026-11-17T12:50:00.000Z',
            rule: {
              id: '92032',
              level: 10,
              description: 'Suspicious PowerShell encoded command execution',
            },
            agent: {
              id: '001',
              name: 'NEXUS-WIN01',
            },
          },
        },
        {
          _id: 'hit-3',
          _source: {
            id: '1763383200.10003',
            timestamp: '2026-11-17T12:40:00.000Z',
            rule: {
              id: '60106',
              level: 5,
              description: 'Windows Logon Success',
            },
            agent: {
              id: '003',
              name: 'NEXUS-WIN02',
            },
          },
        },
        {
          _id: 'hit-4',
          _source: {
            id: '1763382900.10004',
            timestamp: '2026-11-17T12:35:00.000Z',
            rule: {
              id: '503',
              level: 3,
              description: 'Ossec agent started',
            },
            agent: {
              id: '001',
              name: 'NEXUS-WIN01',
            },
          },
        },
      ],
    },
    aggregations: {
      by_severity: {
        buckets: [
          { key: 'low', from: 0, to: 5, doc_count: 3410 },
          { key: 'medium', from: 5, to: 8, doc_count: 720 },
          { key: 'high', from: 8, to: 12, doc_count: 123 },
          { key: 'critical', from: 12, to: 16, doc_count: 12 },
        ],
      },
      alerts_over_time: {
        buckets: [
          { key: Date.parse('2026-11-16T15:00:00.000Z'), doc_count: 420 },
          // 18:00Z intentionally omitted to test empty-interval zero filling
          { key: Date.parse('2026-11-16T21:00:00.000Z'), doc_count: 615 },
          { key: Date.parse('2026-11-17T00:00:00.000Z'), doc_count: 510 },
          { key: Date.parse('2026-11-17T03:00:00.000Z'), doc_count: 0 },
          { key: Date.parse('2026-11-17T06:00:00.000Z'), doc_count: 890 },
          { key: Date.parse('2026-11-17T09:00:00.000Z'), doc_count: 1030 },
          { key: Date.parse('2026-11-17T12:00:00.000Z'), doc_count: 800 },
        ],
      },
    },
  };

export const ZERO_INDEXER_ALERTS_SEARCH_RESPONSE: WazuhIndexerSearchResponse = {
  timed_out: false,
  hits: {
    total: {
      value: 0,
      relation: 'eq',
    },
    hits: [],
  },
  aggregations: {
    by_severity: {
      buckets: [
        { key: 'low', from: 0, to: 5, doc_count: 0 },
        { key: 'medium', from: 5, to: 8, doc_count: 0 },
        { key: 'high', from: 8, to: 12, doc_count: 0 },
        { key: 'critical', from: 12, to: 16, doc_count: 0 },
      ],
    },
    alerts_over_time: {
      buckets: [],
    },
  },
};

export const SAMPLE_PAGINATED_ALERTS_MODULE_RESPONSE: WazuhIndexerSearchResponse =
  {
    timed_out: false,
    _shards: {
      total: 5,
      successful: 5,
      skipped: 0,
      failed: 0,
    },
    hits: {
      total: {
        value: 142,
        relation: 'eq',
      },
      hits: [
        {
          _id: 'doc-win-1',
          _source: {
            id: '1763460000.9001',
            timestamp: '2026-11-18T11:39:00.646+0000',
            rule: {
              id: '60602',
              level: 9,
              firedtimes: 31,
              description: 'Windows application error event.',
              groups: ['windows', 'windows_application'],
              mitre: {
                id: ['T1078'],
                tactic: ['Initial Access', 'Persistence'],
                technique: ['Valid Accounts'],
              },
              pci_dss: ['10.2.4'],
              gdpr: ['IV_35.7.d'],
            },
            agent: {
              id: '003',
              name: 'NEXUS-WIN02',
              ip: '192.168.56.21',
            },
            manager: {
              name: 'wazuh-server',
            },
            decoder: {
              name: 'windows_eventchannel',
            },
            location: 'EventChannel',
            data: {
              win: {
                system: {
                  eventID: '4107',
                  channel: 'Application',
                  providerName: 'Microsoft-Windows-CAPI2',
                  computer: 'NEXUS-WIN02.nexus.local',
                  severityValue: 'ERROR',
                },
                eventdata: {
                  subjectUserName: 'SYSTEM',
                  targetUserName: 'Administrator',
                },
              },
            },
          },
        },
        {
          _id: 'doc-linux-2',
          _source: {
            id: '1763459000.9002',
            timestamp: '2026-11-18T11:20:00.000Z',
            rule: {
              id: '503',
              level: 3,
              description: 'Ossec agent started.',
              groups: ['ossec'],
            },
            agent: {
              id: '001',
              name: 'NEXUS-WIN01',
            },
            decoder: {
              name: 'ossec',
            },
            location: 'ossec-agent',
          },
        },
      ],
    },
    aggregations: {
      scoped_window: {
        filtered: {
          by_severity: {
            buckets: [
              { key: 'low', from: 0, to: 5, doc_count: 3817 },
              { key: 'medium', from: 5, to: 8, doc_count: 1026 },
              { key: 'high', from: 8, to: 12, doc_count: 142 },
              { key: 'critical', from: 12, to: 16, doc_count: 0 },
            ],
          },
          available_agents: {
            buckets: [
              { key: 'NEXUS-WS01', doc_count: 3104 },
              { key: 'NEXUS-WIN01', doc_count: 1044 },
              { key: 'NEXUS-WIN02', doc_count: 719 },
              { key: 'wazuh-server', doc_count: 173 },
            ],
          },
        },
      },
    },
  };

export const DETAILED_AGENTS_LIST_FIXTURE: WazuhAgentsListResponse = {
  error: 0,
  data: {
    affected_items: [
      {
        id: '000',
        name: 'wazuh-server',
        status: 'active',
        ip: '127.0.0.1',
        registerIP: '127.0.0.1',
        version: 'Wazuh v4.14.10',
        group_config_status: 'synced',
        lastKeepAlive: '9999-12-31T23:59:59+00:00',
        dateAdd: '2026-11-04T14:38:09+00:00',
        manager: 'wazuh-server',
        node_name: 'node01',
        os: {
          name: 'Amazon Linux',
          version: '2023',
          arch: 'x86_64',
          platform: 'amzn',
        },
      },
      {
        id: '001',
        name: 'NEXUS-WIN01',
        status: 'active',
        ip: '192.168.56.20',
        registerIP: 'any',
        version: 'Wazuh v4.14.10',
        group: ['default'],
        group_config_status: 'synced',
        lastKeepAlive: '2026-11-18T12:00:13+00:00',
        dateAdd: '2026-11-11T12:09:45+00:00',
        manager: 'wazuh-server',
        node_name: 'node01',
        configSum: 'ab73af41699f13fdd81903b5f23d8d00',
        mergedSum: 'e7c5c4c31c37ff20e25ba7c05c17a7e9',
        os: {
          name: 'Microsoft Windows 10 Pro',
          version: '10.0.19045.2965',
          arch: 'x86_64',
          platform: 'windows',
          build: '19045.2965',
        },
      },
      {
        id: '002',
        name: 'NEXUS-WS01',
        status: 'active',
        ip: '192.168.56.10',
        registerIP: 'any',
        version: 'Wazuh v4.14.10',
        group: ['default'],
        group_config_status: 'synced',
        lastKeepAlive: '2026-11-18T12:00:16+00:00',
        dateAdd: '2026-11-13T12:01:13+00:00',
        manager: 'wazuh-server',
        node_name: 'node01',
        configSum: 'ab73af41699f13fdd81903b5f23d8d00',
        mergedSum: 'e7c5c4c31c37ff20e25ba7c05c17a7e9',
        os: {
          name: 'Microsoft Windows Server 2016 Standard Evaluation',
          version: '10.0.14393.693',
          arch: 'x86_64',
          platform: 'windows',
          build: '14393.693',
        },
      },
      {
        id: '003',
        name: 'NEXUS-WIN02',
        status: 'active',
        ip: '192.168.56.21',
        registerIP: 'any',
        version: 'Wazuh v4.14.10',
        group: ['default'],
        group_config_status: 'synced',
        lastKeepAlive: '2026-11-18T12:00:17+00:00',
        dateAdd: '2026-11-13T13:40:56+00:00',
        manager: 'wazuh-server',
        node_name: 'node01',
        configSum: 'ab73af41699f13fdd81903b5f23d8d00',
        mergedSum: 'e7c5c4c31c37ff20e25ba7c05c17a7e9',
        os: {
          name: 'Microsoft Windows 10 Pro',
          version: '10.0.19045.2965',
          arch: 'x86_64',
          platform: 'windows',
          build: '19045.2965',
        },
      },
    ],
    total_affected_items: 4,
  },
};

export const NETWORK_PER_AGENT_ALERTS_FIXTURE: WazuhIndexerSearchResponse = {
  timed_out: false,
  hits: {
    total: {
      value: 1953,
      relation: 'eq',
    },
    hits: [],
  },
  aggregations: {
    by_agent: {
      buckets: [
        {
          key: '002',
          doc_count: 1375,
          by_severity: {
            buckets: [
              { key: 'low', from: 0, to: 5, doc_count: 1364 },
              { key: 'medium', from: 5, to: 8, doc_count: 9 },
              { key: 'high', from: 8, to: 12, doc_count: 2 },
              { key: 'critical', from: 12, to: 16, doc_count: 0 },
            ],
          },
        },
        {
          key: '001',
          doc_count: 294,
          by_severity: {
            buckets: [
              { key: 'low', from: 0, to: 5, doc_count: 273 },
              { key: 'medium', from: 5, to: 8, doc_count: 19 },
              { key: 'high', from: 8, to: 12, doc_count: 2 },
              { key: 'critical', from: 12, to: 16, doc_count: 0 },
            ],
          },
        },
        {
          key: '003',
          doc_count: 284,
          by_severity: {
            buckets: [
              { key: 'low', from: 0, to: 5, doc_count: 173 },
              { key: 'medium', from: 5, to: 8, doc_count: 20 },
              { key: 'high', from: 8, to: 12, doc_count: 91 },
              { key: 'critical', from: 12, to: 16, doc_count: 0 },
            ],
          },
        },
      ],
    },
  },
};
