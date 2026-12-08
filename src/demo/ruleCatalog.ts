import type { WazuhAgentRawItem } from '../domain/wazuhTypes.ts';

export const DEMO_AD_DOMAIN = 'ad.nexus.test' as const;
export const DEMO_WAZUH_VERSION = 'Wazuh v4.14.10' as const;
export const DEMO_MANAGER_NAME = 'wazuh-server' as const;
export const DEMO_CLUSTER_NODE = 'node01' as const;

export interface VerifiedWazuhRuleSpec {
  readonly ruleId: string;
  readonly level: number;
  readonly description: string;
  readonly groups: readonly string[];
  readonly decoder: 'windows_eventchannel' | 'ossec';
  readonly location: 'EventChannel' | 'ossec-agent' | 'ossec-monitord';
  readonly windowsEventId?: string;
  readonly windowsChannel?: 'Security' | 'Application' | 'System';
  readonly windowsProvider?: string;
  readonly windowsSeverity?: 'AUDIT_SUCCESS' | 'AUDIT_FAILURE' | 'INFORMATION' | 'ERROR';
  readonly mitre?: {
    readonly id: readonly string[];
    readonly tactic: readonly string[];
    readonly technique: readonly string[];
  };
  readonly pci_dss?: readonly string[];
  readonly gdpr?: readonly string[];
  readonly nist_800_53?: readonly string[];
  readonly sourceReference: string;
}

/**
 * Verified Wazuh 4.x rule catalog strictly aligned with the academic laboratory
 * environment (Windows Security/Application/System EventChannel + OSSEC lifecycle).
 *
 * Rules whose exact upstream ID/level could not be verified offline (such as
 * 4728/4732 group-membership subrules or 4719 audit-policy subrules) are
 * intentionally omitted rather than guessed.
 */
export const DEMO_RULE_CATALOG = {
  managerStarted: {
    ruleId: '502',
    level: 3,
    description: 'Wazuh server started.',
    groups: ['ossec'],
    decoder: 'ossec',
    location: 'ossec-monitord',
    pci_dss: ['10.6.1'],
    gdpr: ['IV_35.7.d'],
    sourceReference:
      'wazuh/v4.14.10 ruleset/rules/0015-ossec_rules.xml (internal manager #000 lifecycle)',
  },
  agentStarted: {
    ruleId: '503',
    level: 3,
    description: 'Wazuh agent started.',
    groups: ['ossec'],
    decoder: 'ossec',
    location: 'ossec-agent',
    pci_dss: ['10.6.1'],
    gdpr: ['IV_35.7.d'],
    sourceReference:
      'wazuh/v4.14.10 ruleset/rules/0015-ossec_rules.xml & wazuhFixtures.ts',
  },
  windowsLogonSuccess: {
    ruleId: '60106',
    level: 3,
    description: 'Windows Logon Success.',
    groups: ['windows', 'windows_security', 'authentication_success'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4624',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_SUCCESS',
    pci_dss: ['10.2.5'],
    gdpr: ['IV_32.2'],
    nist_800_53: ['AU.14', 'AC.7'],
    sourceReference: '0580-win-security_rules.xml (lab-observed Event ID 4624)',
  },
  windowsUserLogoff: {
    ruleId: '60137',
    level: 3,
    description: 'Windows User Logoff.',
    groups: ['windows', 'windows_security'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4634',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_SUCCESS',
    sourceReference: '0580-win-security_rules.xml (Event ID 4634)',
  },
  windowsLogonFailure: {
    ruleId: '60122',
    level: 5,
    description: 'Logon failure - Unknown user or bad password.',
    groups: ['windows', 'windows_security', 'authentication_failed'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4625',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_FAILURE',
    pci_dss: ['10.2.4', '10.2.5'],
    gdpr: ['IV_35.7.d', 'IV_32.2'],
    nist_800_53: ['AU.14', 'AC.7'],
    sourceReference: '0580-win-security_rules.xml (lab-observed Event ID 4625)',
  },
  multipleLogonFailures: {
    ruleId: '60204',
    level: 10,
    description: 'Multiple Windows Logon Failures.',
    groups: ['windows', 'windows_security', 'authentication_failures'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4625',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_FAILURE',
    mitre: {
      id: ['T1110'],
      tactic: ['Credential Access'],
      technique: ['Brute Force'],
    },
    pci_dss: ['10.2.4', '10.2.5', '11.4'],
    gdpr: ['IV_35.7.d', 'IV_32.2'],
    nist_800_53: ['AU.14', 'AC.7', 'SI.4'],
    sourceReference:
      '0580-win-security_rules.xml (correlation of Rule 60122 / Event ID 4625)',
  },
  userAccountCreated: {
    ruleId: '60109',
    level: 8,
    description: 'User account enabled or created.',
    groups: ['windows', 'windows_security', 'adduser', 'account_changed'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4720',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_SUCCESS',
    mitre: {
      id: ['T1098'],
      tactic: ['Persistence'],
      technique: ['Account Manipulation'],
    },
    pci_dss: ['8.1.2', '10.2.5'],
    gdpr: ['IV_35.7.d', 'IV_32.2'],
    nist_800_53: ['AC.2', 'IA.4', 'AU.14', 'AC.7'],
    sourceReference:
      'wazuh/v4.14.10 ruleset/rules/0580-win-security_rules.xml (Event ID 4720, level 8, MITRE T1098)',
  },
  userAccountChanged: {
    ruleId: '60110',
    level: 8,
    description: 'User account changed.',
    groups: ['windows', 'windows_security', 'account_changed'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4738',
    windowsChannel: 'Security',
    windowsProvider: 'Microsoft-Windows-Security-Auditing',
    windowsSeverity: 'AUDIT_SUCCESS',
    mitre: {
      id: ['T1098'],
      tactic: ['Persistence'],
      technique: ['Account Manipulation'],
    },
    pci_dss: ['8.1.2', '10.2.5'],
    gdpr: ['IV_35.7.d', 'IV_32.2'],
    nist_800_53: ['AC.2', 'IA.4', 'AU.14', 'AC.7'],
    sourceReference: '0580-win-security_rules.xml (Event ID 4738)',
  },
  windowsApplicationError: {
    ruleId: '60602',
    level: 5,
    description: 'Windows application error event.',
    groups: ['windows', 'windows_application'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '4107',
    windowsChannel: 'Application',
    windowsProvider: 'Microsoft-Windows-CAPI2',
    windowsSeverity: 'ERROR',
    sourceReference:
      '0590-win-application_rules.xml & wazuhFixtures.ts (Event ID 4107 CAPI2)',
  },
  windowsSystemError: {
    ruleId: '61102',
    level: 5,
    description: 'Windows System error event.',
    groups: ['windows', 'windows_system'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '7031',
    windowsChannel: 'System',
    windowsProvider: 'Service Control Manager',
    windowsSeverity: 'ERROR',
    sourceReference: '0595-win-system_rules.xml (Event ID 7031 SCM error)',
  },
  newWindowsServiceCreated: {
    ruleId: '61138',
    level: 3,
    description: 'New Windows Service Created.',
    groups: ['windows', 'windows_system'],
    decoder: 'windows_eventchannel',
    location: 'EventChannel',
    windowsEventId: '7045',
    windowsChannel: 'System',
    windowsProvider: 'Service Control Manager',
    windowsSeverity: 'INFORMATION',
    mitre: {
      id: ['T1543.003'],
      tactic: ['Persistence'],
      technique: ['Windows Service'],
    },
    sourceReference: '0595-win-system_rules.xml (Event ID 7045)',
  },
} as const satisfies Record<string, VerifiedWazuhRuleSpec>;

export type DemoRuleKey = keyof typeof DEMO_RULE_CATALOG;

export interface DemoLabHostProfile {
  readonly id: '001' | '002' | '003';
  readonly name: 'NEXUS-WIN01' | 'NEXUS-WS01' | 'NEXUS-WIN02';
  readonly fqdn: string;
  readonly ip: string;
  readonly primaryUser: string;
  readonly os: NonNullable<WazuhAgentRawItem['os']>;
  readonly dateAddOffsetDays: number;
  readonly keepAliveOffsetSeconds: number;
}

export const DEMO_LAB_HOST_PROFILES: readonly DemoLabHostProfile[] = [
  {
    id: '001',
    name: 'NEXUS-WIN01',
    fqdn: `NEXUS-WIN01.${DEMO_AD_DOMAIN}`,
    ip: '192.168.56.20',
    primaryUser: 'wks.user01',
    os: {
      name: 'Microsoft Windows 10 Pro',
      version: '10.0.19045.2965',
      arch: 'x86_64',
      platform: 'windows',
      build: '19045.2965',
    },
    dateAddOffsetDays: 35,
    keepAliveOffsetSeconds: 15,
  },
  {
    id: '002',
    name: 'NEXUS-WS01',
    fqdn: `NEXUS-WS01.${DEMO_AD_DOMAIN}`,
    ip: '192.168.56.10',
    primaryUser: 'admin.lab',
    os: {
      name: 'Microsoft Windows Server 2016 Standard Evaluation',
      version: '10.0.14393.693',
      arch: 'x86_64',
      platform: 'windows',
      build: '14393.693',
    },
    dateAddOffsetDays: 38,
    keepAliveOffsetSeconds: 11,
  },
  {
    id: '003',
    name: 'NEXUS-WIN02',
    fqdn: `NEXUS-WIN02.${DEMO_AD_DOMAIN}`,
    ip: '192.168.56.21',
    primaryUser: 'wks.user02',
    os: {
      name: 'Microsoft Windows 10 Pro',
      version: '10.0.19045.2965',
      arch: 'x86_64',
      platform: 'windows',
      build: '19045.2965',
    },
    dateAddOffsetDays: 34,
    keepAliveOffsetSeconds: 8,
  },
] as const;

export const DEMO_LAB_ACCOUNTS = {
  domainAdmin: 'admin.lab',
  auditService: 'svc-audit-ro',
  backupService: 'svc-backup',
  helpdesk: 'helpdesk.lab',
  workstation01: 'wks.user01',
  workstation02: 'wks.user02',
  system: 'SYSTEM',
} as const;

