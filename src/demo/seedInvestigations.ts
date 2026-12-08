import { normalizeSecurityAlertHit } from '../domain/alertsDomain.ts';
import type {
  WazuhDemoDataset,
  WazuhIndexerHit,
} from '../domain/wazuhTypes.ts';
import type {
  InvestigationAlertRef,
  InvestigationRecord,
} from '../types/soc.ts';
import {
  DEMO_INVESTIGATION_STORAGE_KEY,
  loadInvestigationsFromStorage,
  saveInvestigationsToStorage,
  toInvestigationAlertRef,
  type StorageLike,
} from '../utils/investigationStorage.ts';
import { DEMO_AD_DOMAIN, DEMO_LAB_ACCOUNTS } from './ruleCatalog.ts';
import { DEMO_SCENARIO_ALERT_IDS } from './seedDataset.ts';

export const DEMO_INVESTIGATION_IDS = {
  case01: 'INV-DEMO-001',
  case02: 'INV-DEMO-002',
} as const;

const MINUTE_MS = 60 * 1000;

function requireHitById(
  hitsById: Map<string, WazuhIndexerHit>,
  docId: string,
): WazuhIndexerHit {
  const found = hitsById.get(docId);
  if (!found) {
    throw new Error(
      `Demo investigation seed requires alert "${docId}", which was not found in dataset.`,
    );
  }
  return found;
}

function buildRefsFromDocIds(
  hitsById: Map<string, WazuhIndexerHit>,
  docIds: readonly string[],
  addedAtIso: string,
): InvestigationAlertRef[] {
  return docIds.map((docId) => {
    const hit = requireHitById(hitsById, docId);
    const normalized = normalizeSecurityAlertHit(hit);
    return toInvestigationAlertRef(normalized, addedAtIso);
  });
}

/**
 * Builds two deterministic, technically grounded demonstration investigations
 * whose `alertRefs` resolve directly against the generated `WazuhDemoDataset`.
 *
 * - Case 01 (`INV-DEMO-001`): Suspicious Authentication Activity on NEXUS-WIN02
 *   (`status: 'investigating'`, analytical hypothesis referencing MITRE T1110
 *   without concluding compromise).
 * - Case 02 (`INV-DEMO-002`): Authorized Active Directory Account Provisioning
 *   on NEXUS-WS01 (`status: 'resolved'`, verified Rules 60106/60109/60110/60137
 *   used as a technically validated substitute for 4728/4732 group-membership
 *   subrules whose exact offline Wazuh 4.14.10 ID/level could not be audited).
 */
export function buildDemoInvestigations(
  dataset: WazuhDemoDataset,
): InvestigationRecord[] {
  const hitsById = new Map<string, WazuhIndexerHit>();
  for (const hit of dataset.alerts) {
    hitsById.set(hit._id, hit);
  }

  // Case 01 timestamps derived directly from correlated burst event
  const burstHit = requireHitById(
    hitsById,
    DEMO_SCENARIO_ALERT_IDS.case01Burst,
  );
  const burstMs = Date.parse(burstHit._source?.timestamp ?? dataset.metadata.generatedAt);
  const case01CreatedIso = new Date(burstMs + 6 * MINUTE_MS).toISOString();
  const case01Note1Iso = new Date(burstMs + 8 * MINUTE_MS).toISOString();
  const case01Note2Iso = new Date(burstMs + 24 * MINUTE_MS).toISOString();
  const case01Note3Iso = new Date(burstMs + 42 * MINUTE_MS).toISOString();

  const case01AlertIds = [
    DEMO_SCENARIO_ALERT_IDS.case01Failures[0],
    DEMO_SCENARIO_ALERT_IDS.case01Failures[3],
    DEMO_SCENARIO_ALERT_IDS.case01Failures[7],
    DEMO_SCENARIO_ALERT_IDS.case01Burst,
    DEMO_SCENARIO_ALERT_IDS.case01FollowupLogon,
  ];

  const case01: InvestigationRecord = {
    id: DEMO_INVESTIGATION_IDS.case01,
    title: 'Atividade suspeita de autenticação — NEXUS-WIN02',
    description:
      `Triagem de uma sequência de falhas consecutivas de autenticação no Windows (Event ID 4625, Rule 60122) que resultou no disparo da regra correlacionada Rule 60204 na estação NEXUS-WIN02 (${DEMO_AD_DOMAIN}). Como hipóteses iniciais, considera-se tentativa de adivinhação de senha (MITRE ATT&CK T1110) ou uso de credenciais incorretas armazenadas em cache de rede. Não há evidência de comprometimento até o momento.`,
    priority: 'high',
    status: 'investigating',
    createdAt: case01CreatedIso,
    updatedAt: case01Note3Iso,
    alertRefs: buildRefsFromDocIds(hitsById, case01AlertIds, case01CreatedIso),
    manualEndpoints: ['NEXUS-WIN02'],
    analystNotes: [
      {
        id: 'OBS-DEMO-01A',
        createdAt: case01Note1Iso,
        content:
          `Triagem inicial: foram registradas 8 falhas consecutivas de Event ID 4625 (Logon Type 3) em cerca de 99 segundos na estação NEXUS-WIN02, originadas do IP 192.168.56.20 (NEXUS-WIN01), acionando a correlação da Rule 60204 (nível 10). As tentativas envolveram as contas ${DEMO_LAB_ACCOUNTS.workstation02}, ${DEMO_LAB_ACCOUNTS.domainAdmin} e ${DEMO_LAB_ACCOUNTS.helpdesk}.`,
      },
      {
        id: 'OBS-DEMO-01B',
        createdAt: case01Note2Iso,
        content:
          `Análise complementar: aproximadamente 19 minutos após a sequência de falhas, foi registrado um logon interativo normal (Event ID 4624, Logon Type 2, Rule 60106) da conta ${DEMO_LAB_ACCOUNTS.workstation02} na NEXUS-WIN02. Não houve criação de contas privilegiadas nem outros eventos críticos subsequentes no host.`,
      },
      {
        id: 'OBS-DEMO-01C',
        createdAt: case01Note3Iso,
        content:
          `Recomendações de validação: (1) confirmar com o operador da NEXUS-WIN01 (192.168.56.20) se houve uso de credenciais expiradas em compartilhamentos SMB/RDP ou scripts locais; (2) conferir os contadores de bloqueio de conta e os logs de autenticação no controlador de domínio NEXUS-WS01; (3) manter o monitoramento de novas ocorrências da Rule 60122/60204 antes de encerrar ou escalar o caso.`,
      },
    ],
    conclusion: '',
  };

  // Case 02 timestamps derived directly from AD provisioning events on NEXUS-WS01
  const createHit = requireHitById(
    hitsById,
    DEMO_SCENARIO_ALERT_IDS.case02AccountCreate,
  );
  const createMs = Date.parse(createHit._source?.timestamp ?? dataset.metadata.generatedAt);
  const case02CreatedIso = new Date(createMs + 18 * MINUTE_MS).toISOString();
  const case02Note1Iso = new Date(createMs + 22 * MINUTE_MS).toISOString();
  const case02Note2Iso = new Date(createMs + 35 * MINUTE_MS).toISOString();
  const case02UpdatedIso = new Date(createMs + 40 * MINUTE_MS).toISOString();

  const case02AlertIds = [
    DEMO_SCENARIO_ALERT_IDS.case02AdminLogon,
    DEMO_SCENARIO_ALERT_IDS.case02AccountCreate,
    DEMO_SCENARIO_ALERT_IDS.case02AccountModify,
    DEMO_SCENARIO_ALERT_IDS.case02AdminLogoff,
  ];

  const case02: InvestigationRecord = {
    id: DEMO_INVESTIGATION_IDS.case02,
    title: 'Criação autorizada de conta no Active Directory — NEXUS-WS01',
    description:
      `Verificação dos eventos de criação de conta no Active Directory (Event ID 4720, Rule 60109, nível 8, MITRE ATT&CK T1098) e alteração de atributos de conta (Event ID 4738, Rule 60110) no controlador de domínio NEXUS-WS01 (${DEMO_AD_DOMAIN}), registrados no cenário demonstrativo.`,
    priority: 'medium',
    status: 'resolved',
    createdAt: case02CreatedIso,
    updatedAt: case02UpdatedIso,
    alertRefs: buildRefsFromDocIds(hitsById, case02AlertIds, case02CreatedIso),
    manualEndpoints: ['NEXUS-WS01'],
    analystNotes: [
      {
        id: 'OBS-DEMO-02A',
        createdAt: case02Note1Iso,
        content:
          `A linha do tempo na NEXUS-WS01 confirma que ${DEMO_LAB_ACCOUNTS.domainAdmin} iniciou sessão RemoteInteractive (Event ID 4624, Logon Type 10) a partir da estação 192.168.56.20, criou a conta de serviço somente leitura "${DEMO_LAB_ACCOUNTS.auditService}" (Event ID 4720 / Rule 60109) e ajustou seus atributos de senha e escopo (Event ID 4738 / Rule 60110).`,
      },
      {
        id: 'OBS-DEMO-02B',
        createdAt: case02Note2Iso,
        content:
          `A sessão administrativa foi encerrada normalmente após cerca de 14 minutos (Event ID 4634 / Rule 60137). A mudança é compatível com a rotina administrativa prevista no laboratório e não foram observadas falhas ou acessos anômalos com a conta "${DEMO_LAB_ACCOUNTS.auditService}".`,
      },
    ],
    conclusion:
      `Caso encerrado como atividade administrativa autorizada no cenário demonstrativo. A conta de serviço "${DEMO_LAB_ACCOUNTS.auditService}" foi criada e configurada na NEXUS-WS01 por ${DEMO_LAB_ACCOUNTS.domainAdmin} em janela de manutenção prevista, com encerramento regular da sessão e sem indícios de persistência indevida.`,
  };

  return [case01, case02];
}

/**
 * Isolated demo storage initializer.
 *
 * Guarantees:
 * - Reads and writes exclusively to `DEMO_INVESTIGATION_STORAGE_KEY`
 *   (`nexus_soc_demo_investigations_v1`), never touching live storage
 *   (`nexus_soc_investigations_v1`).
 * - Idempotent: if the demo storage key already exists (including user-created
 *   or user-deleted demo cases), it preserves user state without overwriting.
 */
export function initializeDemoInvestigationsStorage(
  dataset: WazuhDemoDataset,
  storage: StorageLike | null,
): InvestigationRecord[] {
  const seedRecords = buildDemoInvestigations(dataset);
  if (!storage) {
    return seedRecords;
  }

  const existingRaw = storage.getItem(DEMO_INVESTIGATION_STORAGE_KEY);
  if (existingRaw !== null) {
    return loadInvestigationsFromStorage(
      storage,
      DEMO_INVESTIGATION_STORAGE_KEY,
    );
  }

  return saveInvestigationsToStorage(
    seedRecords,
    storage,
    DEMO_INVESTIGATION_STORAGE_KEY,
  );
}

/**
 * Explicitly restores the two seed demonstration investigations in demo storage
 * without altering live-mode investigations.
 */
export function resetDemoInvestigationsStorage(
  dataset: WazuhDemoDataset,
  storage: StorageLike | null,
): InvestigationRecord[] {
  const seedRecords = buildDemoInvestigations(dataset);
  return saveInvestigationsToStorage(
    seedRecords,
    storage,
    DEMO_INVESTIGATION_STORAGE_KEY,
  );
}

