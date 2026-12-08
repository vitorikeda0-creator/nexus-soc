export {
  DEMO_AD_DOMAIN,
  DEMO_CLUSTER_NODE,
  DEMO_LAB_ACCOUNTS,
  DEMO_LAB_HOST_PROFILES,
  DEMO_MANAGER_NAME,
  DEMO_RULE_CATALOG,
  DEMO_WAZUH_VERSION,
  type DemoLabHostProfile,
  type DemoRuleKey,
  type VerifiedWazuhRuleSpec,
} from './ruleCatalog.ts';
export {
  DEFAULT_DEMO_REFERENCE_TIME_ISO,
  DEMO_DATASET_ID,
  DEMO_DATASET_SEED,
  DEMO_SCENARIO_ALERT_IDS,
  DEMO_WINDOW_DAYS,
  generateDemoDataset,
  getSessionDemoDataset,
  resetSessionDemoDatasetForTesting,
  type GenerateDemoDatasetOptions,
} from './seedDataset.ts';
export {
  DEMO_INVESTIGATION_IDS,
  buildDemoInvestigations,
  initializeDemoInvestigationsStorage,
  resetDemoInvestigationsStorage,
} from './seedInvestigations.ts';
export {
  DEMO_DATASET_STATE_SCHEMA_VERSION,
  DEMO_DATASET_STATE_STORAGE_KEY,
  loadPersistedDemoState,
  resolvePersistedDemoReferenceTime,
  savePersistedDemoState,
  type DemoDatasetStateEnvelopeV1,
} from './demoStateStorage.ts';

