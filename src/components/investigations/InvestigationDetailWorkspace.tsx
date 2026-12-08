import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  Clock,
  Download,
  FileText,
  Info,
  Monitor,
  Plus,
  RefreshCw,
  ShieldAlert,
  Target,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import {
  fetchInvestigationEvidence,
  getActiveDataProviderMode,
} from '../../services/socService';
import type {
  ConnectionStatus,
  InvestigationPriority,
  InvestigationRecord,
  InvestigationStatus,
  SecurityAlertRecord,
  SeverityLevel,
  TimeRangeOption,
} from '../../types/soc';
import {
  buildInvestigationMarkdownReport,
  extractAffectedEndpoints,
  extractMitreSummary,
} from '../../utils/investigationMarkdown';
import { formatDisplayTimestamp } from '../../utils/timestampFormatter';
import { LinkAlertsModal } from './LinkAlertsModal';

interface InvestigationDetailWorkspaceProps {
  investigation: InvestigationRecord;
  timeRange: TimeRangeOption;
  onBack: () => void;
  onUpdateInvestigation: (
    id: string,
    patch: Partial<
      Pick<
        InvestigationRecord,
        | 'title'
        | 'description'
        | 'priority'
        | 'status'
        | 'manualEndpoints'
        | 'conclusion'
      >
    >,
  ) => void;
  onAddAlert: (investigationId: string, alert: SecurityAlertRecord) => void;
  onRemoveAlert: (investigationId: string, refKey: string) => void;
  onAddNote: (investigationId: string, content: string) => void;
  onRemoveNote: (investigationId: string, noteId: string) => void;
  onDeleteInvestigation: (investigationId: string) => void;
  onNavigateToAgentAlerts?: (agentName: string) => void;
}

const PRIORITY_STYLES: Record<SeverityLevel, string> = {
  critical: 'bg-[#31171a] border-[#5b2429] text-red-300',
  high: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  medium: 'bg-[#13293a] border-[#214866] text-sky-300',
  low: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
};

const STATUS_STYLES: Record<InvestigationStatus, string> = {
  open: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  investigating: 'bg-[#13293a] border-[#214866] text-sky-300',
  resolved: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
};

function parseSortableTime(raw?: string | null, fallback?: string): number {
  const target = raw ?? fallback ?? '';
  const normalized = target.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? 0 : ts;
}

export const InvestigationDetailWorkspace: React.FC<
  InvestigationDetailWorkspaceProps
> = ({
  investigation,
  timeRange,
  onBack,
  onUpdateInvestigation,
  onAddAlert,
  onRemoveAlert,
  onAddNote,
  onRemoveNote,
  onDeleteInvestigation,
  onNavigateToAgentAlerts,
}) => {
    const { preferences } = useMonitoringPreferences();
    const isDemoMode = getActiveDataProviderMode() === 'demo';
    const [evidence, setEvidence] = useState<SecurityAlertRecord[]>([]);
    const [missingRefs, setMissingRefs] = useState<string[]>([]);
    const [indexerConnection, setIndexerConnection] =
      useState<ConnectionStatus | null>(null);
    const [isLoadingEvidence, setIsLoadingEvidence] = useState<boolean>(false);

    const [isEditingOverview, setIsEditingOverview] = useState<boolean>(false);
    const [editTitle, setEditTitle] = useState<string>(investigation.title);
    const [editDescription, setEditDescription] = useState<string>(
      investigation.description,
    );

    const [noteInput, setNoteInput] = useState<string>('');
    const [endpointInput, setEndpointInput] = useState<string>('');
    const [conclusionDraft, setConclusionDraft] = useState<string>(
      investigation.conclusion,
    );
    const [conclusionSavedNotice, setConclusionSavedNotice] =
      useState<boolean>(false);

    const [linkModalOpen, setLinkModalOpen] = useState<boolean>(false);
    const [confirmDelete, setConfirmDelete] = useState<boolean>(false);

    useEffect(() => {
      setEditTitle(investigation.title);
      setEditDescription(investigation.description);
      setConclusionDraft(investigation.conclusion);
      setConclusionSavedNotice(false);
      setConfirmDelete(false);
    }, [
      investigation.id,
      investigation.title,
      investigation.description,
      investigation.conclusion,
    ]);

    const refTokens = useMemo(
      () =>
        Array.from(
          new Set(
            investigation.alertRefs.map((ref) => ref.documentId ?? ref.alertId),
          ),
        ),
      [investigation.alertRefs],
    );

    const syncRequestIdRef = useRef(0);
    const syncControllerRef = useRef<AbortController | null>(null);

    const syncEvidence = useCallback(async () => {
      syncControllerRef.current?.abort();
      if (refTokens.length === 0) {
        setEvidence([]);
        setMissingRefs([]);
        setIndexerConnection(null);
        return;
      }

      const controller = new AbortController();
      syncControllerRef.current = controller;
      const reqId = ++syncRequestIdRef.current;

      setIsLoadingEvidence(true);
      try {
        const response = await fetchInvestigationEvidence(
          refTokens,
          controller.signal,
        );
        if (reqId !== syncRequestIdRef.current || controller.signal.aborted) {
          return;
        }
        setEvidence(response.evidence);
        setMissingRefs(response.missingRefs);
        setIndexerConnection(response.indexerConnection);
      } catch {
        // Ignore aborted evidence refreshes when navigating away or switching cases
      } finally {
        if (reqId === syncRequestIdRef.current) {
          setIsLoadingEvidence(false);
        }
      }
    }, [refTokens]);

    useEffect(() => {
      void syncEvidence();
      return () => {
        syncControllerRef.current?.abort();
      };
    }, [syncEvidence]);

    const evidenceMap = useMemo(() => {
      const map = new Map<string, SecurityAlertRecord>();
      for (const item of evidence) {
        map.set(item.id, item);
        if (item.documentId) {
          map.set(item.documentId, item);
        }
      }
      return map;
    }, [evidence]);

    const missingSet = useMemo(() => new Set(missingRefs), [missingRefs]);

    const linkedRefKeys = useMemo(() => {
      const set = new Set<string>();
      for (const ref of investigation.alertRefs) {
        set.add(ref.refKey);
        set.add(ref.alertId);
        if (ref.documentId) set.add(ref.documentId);
      }
      return set;
    }, [investigation.alertRefs]);

    const affectedEndpoints = useMemo(
      () => extractAffectedEndpoints(investigation, evidence),
      [evidence, investigation],
    );

    const mitreSummary = useMemo(
      () => extractMitreSummary(evidence),
      [evidence],
    );

    // Chronological timeline combining real Wazuh evidence and analyst observations
    const timelineEntries = useMemo(() => {
      type TimelineItem =
        | {
          kind: 'evidence';
          sortMs: number;
          id: string;
          timestamp: string;
          title: string;
          subtitle: string;
          severity: SeverityLevel;
          ruleLevel: number;
          ruleId: string;
          agentName: string;
          verified: boolean;
          unavailable: boolean;
        }
        | {
          kind: 'observation';
          sortMs: number;
          id: string;
          timestamp: string;
          content: string;
        };

      const items: TimelineItem[] = [];

      for (const ref of investigation.alertRefs) {
        const live =
          evidenceMap.get(ref.refKey) ??
          (ref.documentId ? evidenceMap.get(ref.documentId) : undefined) ??
          evidenceMap.get(ref.alertId);
        const isUnavailable =
          Boolean(indexerConnection?.connected) &&
          (missingSet.has(ref.refKey) ||
            (ref.documentId ? missingSet.has(ref.documentId) : false) ||
            missingSet.has(ref.alertId));

        const rawTs = live?.rawTimestamp ?? ref.rawTimestamp;
        items.push({
          kind: 'evidence',
          sortMs: parseSortableTime(rawTs, live?.timestamp ?? ref.timestamp),
          id: ref.refKey,
          timestamp: live?.timestamp ?? ref.timestamp,
          title: live?.description ?? ref.description,
          subtitle: `Rule #${live?.ruleId ?? ref.ruleId} (L${live?.ruleLevel ?? ref.ruleLevel}) · Agent ${live?.agentName ?? ref.agentName}`,
          severity: live?.severity ?? ref.severity,
          ruleLevel: live?.ruleLevel ?? ref.ruleLevel,
          ruleId: live?.ruleId ?? ref.ruleId,
          agentName: live?.agentName ?? ref.agentName,
          verified: Boolean(live),
          unavailable: !live && isUnavailable,
        });
      }

      for (const note of investigation.analystNotes) {
        items.push({
          kind: 'observation',
          sortMs: parseSortableTime(note.createdAt),
          id: note.id,
          timestamp: note.createdAt,
          content: note.content,
        });
      }

      return items.sort((a, b) => a.sortMs - b.sortMs);
    }, [
      evidenceMap,
      indexerConnection?.connected,
      investigation.alertRefs,
      investigation.analystNotes,
      missingSet,
    ]);

    const handleSaveOverview = (event: React.FormEvent) => {
      event.preventDefault();
      if (!editTitle.trim()) return;
      onUpdateInvestigation(investigation.id, {
        title: editTitle.trim(),
        description: editDescription.trim(),
      });
      setIsEditingOverview(false);
    };

    const handleAddNoteSubmit = (event: React.FormEvent) => {
      event.preventDefault();
      if (!noteInput.trim()) return;
      onAddNote(investigation.id, noteInput.trim());
      setNoteInput('');
    };

    const handleAddManualEndpoint = (event: React.FormEvent) => {
      event.preventDefault();
      const cleaned = endpointInput.trim();
      if (!cleaned) return;
      onUpdateInvestigation(investigation.id, {
        manualEndpoints: [...investigation.manualEndpoints, cleaned],
      });
      setEndpointInput('');
    };

    const handleRemoveManualEndpoint = (name: string) => {
      onUpdateInvestigation(investigation.id, {
        manualEndpoints: investigation.manualEndpoints.filter(
          (item) => item !== name,
        ),
      });
    };

    const handleSaveConclusion = () => {
      onUpdateInvestigation(investigation.id, {
        conclusion: conclusionDraft,
      });
      setConclusionSavedNotice(true);
      window.setTimeout(() => setConclusionSavedNotice(false), 2500);
    };

    const handleExportMarkdown = () => {
      const markdown = buildInvestigationMarkdownReport(
        investigation,
        evidence,
        missingRefs,
        { isDemoMode },
      );
      const blob = new Blob([markdown], {
        type: 'text/markdown;charset=utf-8;',
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${investigation.id.toLowerCase()}.md`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    };

    return (
      <div className="space-y-3.5">
        {/* Top Action & Local Storage Banner */}
        <section className="soc-card p-4 sm:p-5">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={onBack}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#1f2d27] bg-[#101714] px-3 text-[12px] font-medium text-[#cfd9d5] hover:border-[#2e4239] hover:text-white transition-colors"
              >
                <ArrowLeft className="h-3.5 w-3.5 text-emerald-400" />
                <span>All Investigations</span>
              </button>

              <span className="rounded-md border border-[#24362e] bg-[#0e1512] px-2.5 py-1 font-mono text-[12px] font-semibold text-emerald-300">
                {investigation.id}
              </span>

              <span
                className={`rounded-md border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${STATUS_STYLES[investigation.status]}`}
              >
                {investigation.status}
              </span>

              <span
                className={`rounded-md border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${PRIORITY_STYLES[investigation.priority]}`}
              >
                {investigation.priority} Priority
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportMarkdown}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#214e38] bg-[#122b20] px-3 text-[12px] font-medium text-emerald-300 hover:bg-[#173628] transition-colors"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export Markdown</span>
              </button>

              {!confirmDelete ? (
                <button
                  type="button"
                  onClick={() => setConfirmDelete(true)}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#472125] bg-[#241416] px-3 text-[12px] font-medium text-red-300 hover:bg-[#31171a] transition-colors"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Delete</span>
                </button>
              ) : (
                <div className="inline-flex items-center gap-1.5 rounded-lg border border-[#5b2429] bg-[#2c1518] px-2.5 py-1">
                  <span className="text-[11px] text-red-200">Delete case?</span>
                  <button
                    type="button"
                    onClick={() => onDeleteInvestigation(investigation.id)}
                    className="rounded bg-red-600/80 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-red-600"
                  >
                    Confirm
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(false)}
                    className="rounded px-1.5 py-0.5 text-[11px] text-[#cfd9d5] hover:text-white"
                  >
                    Cancel
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Local Storage Notice */}
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-[#1d2b24] bg-[#0c1210] px-3 py-2 text-[11px] text-[#85948f]">
            <Info className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <span>
              {isDemoMode
                ? 'Case edits and analyst notes are saved locally in isolated demo browser storage and do not modify dataset alerts.'
                : 'Investigations, alert references, and analyst notes are stored locally in this browser and are not synchronized across computers. Original Wazuh alerts remain untouched.'}
            </span>
          </div>
        </section>

        {/* Main Workspace Grid */}
        <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-12">
          {/* Left 8 Columns: Overview, Associated Alerts, Chronological Timeline, Conclusion */}
          <div className="space-y-3.5 xl:col-span-8">
            {/* Investigation Overview */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <FileText className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
                  <div>
                    <h2 className="text-[15px] font-semibold text-white">
                      Investigation Overview
                    </h2>
                    <p className="font-mono text-[11px] text-[#7f8e88]">
                      Created:{' '}
                      {formatDisplayTimestamp(
                        investigation.createdAt,
                        preferences,
                      )}{' '}
                      · Updated:{' '}
                      {formatDisplayTimestamp(
                        investigation.updatedAt,
                        preferences,
                      )}
                    </p>
                  </div>
                </div>

                {!isEditingOverview && (
                  <button
                    type="button"
                    onClick={() => setIsEditingOverview(true)}
                    className="rounded-lg border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[11.5px] font-medium text-emerald-300 hover:border-emerald-500/40"
                  >
                    Edit Overview
                  </button>
                )}
              </div>

              {isEditingOverview ? (
                <form onSubmit={handleSaveOverview} className="mt-3 space-y-2.5">
                  <input
                    type="text"
                    required
                    value={editTitle}
                    onChange={(e) => setEditTitle(e.target.value)}
                    className="h-9 w-full rounded-lg border border-[#22322b] bg-[#0c1210] px-3 text-[13.5px] font-semibold text-white focus:border-emerald-500/60 focus:outline-none"
                  />
                  <textarea
                    rows={3}
                    value={editDescription}
                    onChange={(e) => setEditDescription(e.target.value)}
                    className="w-full rounded-lg border border-[#22322b] bg-[#0c1210] px-3 py-2 text-[12.5px] text-[#cfd9d5] focus:border-emerald-500/60 focus:outline-none"
                  />
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setEditTitle(investigation.title);
                        setEditDescription(investigation.description);
                        setIsEditingOverview(false);
                      }}
                      className="rounded border border-[#24342d] px-3 py-1 text-[12px] text-[#9aa8a2] hover:text-white"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="rounded border border-[#245940] bg-[#163a29] px-3 py-1 text-[12px] font-medium text-white hover:bg-[#1b4632]"
                    >
                      Save Overview
                    </button>
                  </div>
                </form>
              ) : (
                <div className="mt-3">
                  <h3 className="text-[16px] font-bold text-white">
                    {investigation.title}
                  </h3>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-[#a6b4ae]">
                    {investigation.description || 'No description provided.'}
                  </p>
                </div>
              )}
            </section>

            {/* Associated Security Alerts (Verified against Live Indexer) */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex items-start gap-2.5">
                  <ShieldAlert className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
                  <div>
                    <h2 className="text-[15px] font-semibold text-white">
                      Associated Security Alerts ({investigation.alertRefs.length})
                    </h2>
                    <p className="text-[11.5px] text-[#7f8e88]">
                      {isDemoMode
                        ? 'Wazuh-schema evidence resolved locally from the demonstration dataset'
                        : 'Real Wazuh evidence verified read-only via Indexer (wazuh-alerts-*)'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {investigation.alertRefs.length > 0 && (
                    <button
                      type="button"
                      onClick={() => void syncEvidence()}
                      disabled={isLoadingEvidence}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#1f2d27] bg-[#101714] px-2.5 text-[11.5px] font-medium text-[#b4c0bb] hover:text-white disabled:opacity-50"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${isLoadingEvidence ? 'animate-spin text-emerald-400' : ''}`}
                      />
                      <span>Verify Evidence</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => setLinkModalOpen(true)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 text-[11.5px] font-medium text-white hover:bg-[#1b4632]"
                  >
                    <Plus className="h-3.5 w-3.5 text-emerald-300" />
                    <span>Link Alert</span>
                  </button>
                </div>
              </div>

              {/* Indexer Connection / Missing Evidence Banners */}
              {indexerConnection && !indexerConnection.connected && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#5b2429] bg-[#241316] px-3 py-2 text-[12px] text-red-200">
                  <span>
                    {indexerConnection.label}: {indexerConnection.detail}.
                    Showing saved local references.
                  </span>
                  <button
                    type="button"
                    onClick={() => void syncEvidence()}
                    className="rounded border border-[#5b2429] bg-[#31171a] px-2.5 py-0.5 text-[11px] font-medium text-white"
                  >
                    Retry
                  </button>
                </div>
              )}

              {indexerConnection?.connected && missingRefs.length > 0 && (
                <div className="mt-3 flex items-start gap-2 rounded-lg border border-[#5b3d17] bg-[#2a1d0f] px-3 py-2 text-[12px] text-amber-200">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <span>
                    {missingRefs.length} referenced alert(s) could not be found in
                    the Wazuh Indexer (indices may have rotated or been removed).
                    Preserved reference metadata is flagged below.
                  </span>
                </div>
              )}

              {investigation.alertRefs.length === 0 ? (
                <div className="mt-3 rounded-lg border border-[#1d2a24] bg-[#0c1210] px-4 py-6 text-center">
                  <p className="text-[13px] font-medium text-[#cfd9d5]">
                    No security alerts linked yet
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#7a8a84]">
                    {isDemoMode
                      ? 'Link alerts from the demonstration dataset or add them directly from the Alerts inspection drawer.'
                      : 'Link real alerts from the Wazuh Indexer or add them directly from the Alerts inspection drawer.'}
                  </p>
                </div>
              ) : (
                <div className="mt-3 space-y-2">
                  {investigation.alertRefs.map((ref) => {
                    const live =
                      evidenceMap.get(ref.refKey) ??
                      (ref.documentId
                        ? evidenceMap.get(ref.documentId)
                        : undefined) ??
                      evidenceMap.get(ref.alertId);
                    const isMissingInIndexer =
                      Boolean(indexerConnection?.connected) &&
                      (missingSet.has(ref.refKey) ||
                        (ref.documentId
                          ? missingSet.has(ref.documentId)
                          : false) ||
                        missingSet.has(ref.alertId));

                    const sev = live?.severity ?? ref.severity;
                    const level = live?.ruleLevel ?? ref.ruleLevel;
                    const ruleId = live?.ruleId ?? ref.ruleId;
                    const desc = live?.description ?? ref.description;
                    const agent = live?.agentName ?? ref.agentName;
                    const ts = live?.timestamp ?? ref.timestamp;

                    return (
                      <div
                        key={ref.refKey}
                        className="soc-card-inner flex flex-col gap-2.5 p-3 sm:flex-row sm:items-start sm:justify-between"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold capitalize ${PRIORITY_STYLES[sev]}`}
                            >
                              {sev}
                            </span>
                            <span className="font-mono text-[11px] text-[#98a6a0]">
                              Rule #{ruleId} (L{level})
                            </span>
                            <span className="font-mono text-[11px] text-emerald-400">
                              {agent}
                            </span>
                            <span className="font-mono text-[11px] text-[#7f8e88]">
                              {formatDisplayTimestamp(
                                live?.rawTimestamp ?? ref.rawTimestamp ?? ts,
                                preferences,
                              )}
                            </span>

                            {isLoadingEvidence ? (
                              <span className="rounded border border-[#24342d] bg-[#101714] px-2 py-0.5 text-[10px] text-[#8fa39b]">
                                Verifying...
                              </span>
                            ) : live ? (
                              <span className="inline-flex items-center gap-1 rounded border border-[#1f4f38] bg-[#0f241a] px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                                <CheckCircle2 className="h-3 w-3" />
                                {isDemoMode
                                  ? 'Verified in Demo Dataset'
                                  : 'Verified in Indexer'}
                              </span>
                            ) : isMissingInIndexer ? (
                              <span className="inline-flex items-center gap-1 rounded border border-[#5b3d17] bg-[#2c1e0f] px-2 py-0.5 text-[10px] font-medium text-amber-300">
                                <AlertTriangle className="h-3 w-3" />
                                No longer in Indexer
                              </span>
                            ) : (
                              <span className="rounded border border-[#26342e] bg-[#121916] px-2 py-0.5 text-[10px] text-[#8f9e98]">
                                Saved Reference
                              </span>
                            )}
                          </div>

                          <p className="mt-1.5 text-[12.5px] font-medium text-[#e3ebe7]">
                            {desc}
                          </p>

                          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 font-mono text-[10.5px] text-[#75857f]">
                            <span>Alert Ref: {ref.alertId}</span>
                            {live?.windowsEventId && (
                              <span>Win EventID: {live.windowsEventId}</span>
                            )}
                            {live?.agentIp && <span>IP: {live.agentIp}</span>}
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={() =>
                            onRemoveAlert(investigation.id, ref.refKey)
                          }
                          title="Remove alert reference from this investigation (does not modify Wazuh)"
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-[#2a3832] bg-[#101714] px-2.5 py-1 text-[11px] text-[#98a6a0] hover:border-[#5b2429] hover:text-red-300 transition-colors"
                        >
                          <X className="h-3 w-3" />
                          <span>Unlink</span>
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Chronological Event Timeline (Evidence vs. Analyst Observations clearly distinguished) */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex items-start gap-2.5">
                <Clock className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
                <div>
                  <h2 className="text-[15px] font-semibold text-white">
                    Chronological Event Timeline
                  </h2>
                  <p className="text-[11.5px] text-[#7f8e88]">
                    {isDemoMode
                      ? 'Distinguishes demonstration dataset evidence from analyst-entered observations'
                      : 'Distinguishes real Wazuh Indexer evidence from analyst-entered observations'}
                  </p>
                </div>
              </div>

              {timelineEntries.length === 0 ? (
                <p className="mt-3 text-[12px] text-[#7a8a84]">
                  No alerts or observations recorded in the timeline yet.
                </p>
              ) : (
                <ol className="mt-4 space-y-3 border-l border-[#22342c] pl-4">
                  {timelineEntries.map((entry) =>
                    entry.kind === 'evidence' ? (
                      <li key={`ev-${entry.id}`} className="relative">
                        <span
                          className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-[#0b110e] bg-emerald-400"
                          aria-hidden="true"
                        />
                        <div className="rounded-lg border border-[#1d2c25] bg-[#0e1512] p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
                                {isDemoMode ? 'Demo Evidence' : 'Wazuh Evidence'}
                              </span>
                              <span
                                className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold capitalize ${PRIORITY_STYLES[entry.severity]}`}
                              >
                                {entry.severity}
                              </span>
                              {entry.unavailable && (
                                <span className="rounded border border-[#5b3d17] bg-[#2c1e0f] px-1.5 py-0.5 text-[10px] text-amber-300">
                                  Missing in Indexer
                                </span>
                              )}
                            </div>
                            <span className="font-mono text-[11px] text-[#85948f]">
                              {formatDisplayTimestamp(
                                entry.timestamp,
                                preferences,
                              )}
                            </span>
                          </div>
                          <p className="mt-1.5 text-[12.5px] font-medium text-white">
                            {entry.title}
                          </p>
                          <p className="mt-0.5 font-mono text-[11px] text-[#8a9993]">
                            {entry.subtitle}
                          </p>
                        </div>
                      </li>
                    ) : (
                      <li key={`obs-${entry.id}`} className="relative">
                        <span
                          className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-[#0b110e] bg-sky-400"
                          aria-hidden="true"
                        />
                        <div className="rounded-lg border border-[#213342] bg-[#0d141a] p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-sky-300">
                              Analyst Observation
                            </span>
                            <span className="font-mono text-[11px] text-[#85948f]">
                              {formatDisplayTimestamp(
                                entry.timestamp,
                                preferences,
                              )}
                            </span>
                          </div>
                          <p className="mt-1.5 text-[12.5px] leading-relaxed text-[#d8e1dd] whitespace-pre-wrap">
                            {entry.content}
                          </p>
                        </div>
                      </li>
                    ),
                  )}
                </ol>
              )}
            </section>

            {/* Final Investigation Conclusion */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
                  <div>
                    <h2 className="text-[15px] font-semibold text-white">
                      Final Investigation Conclusion
                    </h2>
                    <p className="text-[11.5px] text-[#7f8e88]">
                      Analyst assessment documented manually (never auto-classified
                      from alerts)
                    </p>
                  </div>
                </div>

                {conclusionSavedNotice && (
                  <span className="text-[11.5px] font-medium text-emerald-400">
                    Conclusion saved
                  </span>
                )}
              </div>

              <textarea
                rows={4}
                value={conclusionDraft}
                onChange={(e) => setConclusionDraft(e.target.value)}
                placeholder="Document verified findings, root cause (e.g. false positive, benign admin activity, misconfiguration, or escalated security event), and final rationale..."
                className="mt-3 w-full rounded-lg border border-[#1f2d27] bg-[#0c1210] px-3 py-2 text-[12.5px] text-[#e3ebe7] placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
              />
              <div className="mt-2.5 flex justify-end">
                <button
                  type="button"
                  onClick={handleSaveConclusion}
                  className="rounded-lg border border-[#245940] bg-[#163a29] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#1b4632]"
                >
                  Save Conclusion
                </button>
              </div>
            </section>
          </div>

          {/* Right 4 Columns: Status/Priority Controls, Affected Endpoints, MITRE, Analyst Notes */}
          <div className="space-y-3.5 xl:col-span-4">
            {/* Status & Priority Controls */}
            <section className="soc-card p-4 sm:p-5">
              <h2 className="text-[14px] font-semibold text-white">
                Case Controls
              </h2>

              <div className="mt-3 space-y-3">
                <div>
                  <label
                    htmlFor="case-status-select"
                    className="block text-[11.5px] font-medium text-[#85948f]"
                  >
                    Investigation Status
                  </label>
                  <div className="relative mt-1">
                    <select
                      id="case-status-select"
                      name="investigationStatus"
                      value={investigation.status}
                      onChange={(e) =>
                        onUpdateInvestigation(investigation.id, {
                          status: e.target.value as InvestigationStatus,
                        })
                      }
                      className="soc-select text-white"
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </select>
                    <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="case-priority-select"
                    className="block text-[11.5px] font-medium text-[#85948f]"
                  >
                    Priority Level
                  </label>
                  <div className="relative mt-1">
                    <select
                      id="case-priority-select"
                      name="investigationPriority"
                      value={investigation.priority}
                      onChange={(e) =>
                        onUpdateInvestigation(investigation.id, {
                          priority: e.target.value as InvestigationPriority,
                        })
                      }
                      className="soc-select text-white"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                    <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
                  </div>
                </div>
              </div>
            </section>

            {/* Affected Endpoints */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex items-center gap-2">
                <Monitor className="h-4 w-4 text-emerald-400" />
                <h2 className="text-[14px] font-semibold text-white">
                  Affected Endpoints
                </h2>
              </div>

              <div className="mt-3 space-y-2">
                {affectedEndpoints.fromAlerts.length === 0 &&
                  affectedEndpoints.manualOnly.length === 0 ? (
                  <p className="text-[12px] text-[#7a8a84]">
                    No endpoints associated yet.
                  </p>
                ) : (
                  <>
                    {affectedEndpoints.fromAlerts.map((ep) => (
                      <div
                        key={`ev-ep-${ep}`}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#1d2a24] bg-[#0e1512] px-3 py-2"
                      >
                        <div className="min-w-0">
                          <span className="block font-mono text-[12px] font-semibold text-white truncate">
                            {ep}
                          </span>
                          <span className="block text-[10px] text-emerald-400/90">
                            From Wazuh alert evidence
                          </span>
                        </div>
                        {onNavigateToAgentAlerts && (
                          <button
                            type="button"
                            onClick={() => onNavigateToAgentAlerts(ep)}
                            className="shrink-0 text-[11px] font-medium text-emerald-400 hover:text-emerald-300"
                          >
                            Alerts →
                          </button>
                        )}
                      </div>
                    ))}

                    {affectedEndpoints.manualOnly.map((ep) => (
                      <div
                        key={`man-ep-${ep}`}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#213342] bg-[#0d141a] px-3 py-2"
                      >
                        <div className="min-w-0">
                          <span className="block font-mono text-[12px] font-semibold text-white truncate">
                            {ep}
                          </span>
                          <span className="block text-[10px] text-sky-300">
                            Analyst-noted endpoint
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleRemoveManualEndpoint(ep)}
                          aria-label={`Remove manual endpoint ${ep}`}
                          className="text-[#85948f] hover:text-red-300"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    ))}
                  </>
                )}
              </div>

              <form
                onSubmit={handleAddManualEndpoint}
                className="mt-3 flex gap-2 border-t border-[#18231e] pt-3"
              >
                <input
                  type="text"
                  value={endpointInput}
                  onChange={(e) => setEndpointInput(e.target.value)}
                  placeholder="Add endpoint manually..."
                  className="h-8 flex-1 rounded-lg border border-[#1f2d27] bg-[#0c1210] px-2.5 font-mono text-[11.5px] text-white placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
                />
                <button
                  type="submit"
                  className="inline-flex h-8 items-center rounded-lg border border-[#25362e] bg-[#121a16] px-2.5 text-[11.5px] font-medium text-emerald-300 hover:border-emerald-500/40"
                >
                  Add
                </button>
              </form>
            </section>

            {/* Available MITRE ATT&CK Information */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex items-center gap-2">
                <Target className="h-4 w-4 text-emerald-400" />
                <h2 className="text-[14px] font-semibold text-white">
                  MITRE ATT&amp;CK (Verified Alerts)
                </h2>
              </div>

              {mitreSummary.tactics.length === 0 &&
                mitreSummary.techniques.length === 0 ? (
                <p className="mt-2.5 text-[12px] text-[#7a8a84]">
                  No MITRE ATT&amp;CK tactics or techniques reported in the
                  verified alerts for this case.
                </p>
              ) : (
                <div className="mt-3 space-y-2.5">
                  {mitreSummary.tactics.length > 0 && (
                    <div>
                      <span className="block text-[11px] text-[#7f8e88]">
                        Tactics
                      </span>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {mitreSummary.tactics.map((tactic) => (
                          <span
                            key={tactic}
                            className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300"
                          >
                            {tactic}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {mitreSummary.techniques.length > 0 && (
                    <div>
                      <span className="block text-[11px] text-[#7f8e88]">
                        Techniques
                      </span>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {mitreSummary.techniques.map((tech, idx) => (
                          <span
                            key={`${tech.name}-${idx}`}
                            className="rounded border border-[#263830] bg-[#111916] px-2 py-0.5 text-[11px] text-[#d5e0dc]"
                          >
                            {tech.name}
                            {tech.id && tech.id !== tech.name ? (
                              <span className="ml-1 font-mono text-[10.5px] text-emerald-400">
                                ({tech.id})
                              </span>
                            ) : null}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </section>

            {/* Analyst Observations */}
            <section className="soc-card p-4 sm:p-5">
              <div className="flex items-center gap-2">
                <UserCheck className="h-4 w-4 text-sky-400" />
                <h2 className="text-[14px] font-semibold text-white">
                  Analyst Notes ({investigation.analystNotes.length})
                </h2>
              </div>

              <form onSubmit={handleAddNoteSubmit} className="mt-3 space-y-2">
                <textarea
                  rows={3}
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Record analyst observation, triage step, or verification finding..."
                  className="w-full rounded-lg border border-[#1f2d27] bg-[#0c1210] px-3 py-2 text-[12px] text-[#e3ebe7] placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!noteInput.trim()}
                  className="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 text-[12px] font-medium text-white hover:bg-[#1b4632] disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5 text-emerald-300" />
                  <span>Add Observation</span>
                </button>
              </form>

              <div className="mt-3 space-y-2">
                {investigation.analystNotes.length === 0 ? (
                  <p className="text-[11.5px] text-[#7a8a84]">
                    No analyst observations recorded yet.
                  </p>
                ) : (
                  investigation.analystNotes.map((note) => (
                    <div
                      key={note.id}
                      className="rounded-lg border border-[#213342] bg-[#0d141a] p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10.5px] text-sky-300">
                          {formatDisplayTimestamp(note.createdAt, preferences)}
                        </span>
                        <button
                          type="button"
                          onClick={() => onRemoveNote(investigation.id, note.id)}
                          aria-label="Remove analyst note"
                          className="text-[#7f8e88] hover:text-red-300"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      <p className="mt-1 text-[12px] leading-relaxed text-[#d8e1dd] whitespace-pre-wrap">
                        {note.content}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>
        </div>

        {/* Modal to Search & Link Additional Real Alerts */}
        <LinkAlertsModal
          open={linkModalOpen}
          timeRange={timeRange}
          linkedRefKeys={linkedRefKeys}
          onClose={() => setLinkModalOpen(false)}
          onLinkAlert={(alert) => onAddAlert(investigation.id, alert)}
        />
      </div>
    );
  };
