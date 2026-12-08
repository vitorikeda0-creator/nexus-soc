import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Clock,
  Cpu,
  FileCode2,
  FolderPlus,
  Plus,
  Shield,
  Target,
  X,
} from 'lucide-react';
import { NEXUS_SEVERITY_RANGES } from '../../config/severityClassification';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import { getActiveDataProviderMode } from '../../services/socService';
import type {
  InvestigationPriority,
  InvestigationRecord,
  SecurityAlertRecord,
  SeverityLevel,
} from '../../types/soc';
import { formatDisplayTimestamp } from '../../utils/timestampFormatter';
import {
  addAlertToInvestigationRecord,
  createInvestigationRecord,
  getInvestigationStorageKey,
  loadInvestigationsFromStorage,
} from '../../utils/investigationStorage';

interface AlertInspectionDrawerProps {
  alert: SecurityAlertRecord | null;
  onClose: () => void;
  onOpenInvestigation?: (investigationId: string) => void;
}

const SEVERITY_BADGE_STYLES: Record<
  SeverityLevel,
  { label: string; classes: string }
> = {
  critical: {
    label: 'Critical',
    classes: 'bg-[#31171a] border-[#5b2429] text-red-300',
  },
  high: {
    label: 'High',
    classes: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  },
  medium: {
    label: 'Medium',
    classes: 'bg-[#13293a] border-[#214866] text-sky-300',
  },
  low: {
    label: 'Low',
    classes: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
  },
};

interface FieldRowProps {
  label: string;
  value: string | number | null | undefined;
  mono?: boolean;
}

const FieldRow: React.FC<FieldRowProps> = ({ label, value, mono = false }) => {
  if (value === null || value === undefined || value === '') {
    return null;
  }

  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4 py-1.5 border-b border-[#18231e] last:border-b-0">
      <span className="text-[11.5px] text-[#7f8e88] shrink-0">{label}</span>
      <span
        className={`text-[12.5px] text-[#e3ebe7] sm:text-right [overflow-wrap:anywhere] ${mono ? 'font-mono' : 'font-medium'
          }`}
      >
        {value}
      </span>
    </div>
  );
};

export const AlertInspectionDrawer: React.FC<AlertInspectionDrawerProps> = ({
  alert,
  onClose,
  onOpenInvestigation,
}) => {
  const { preferences } = useMonitoringPreferences();
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>(
    [],
  );
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [showCreateForm, setShowCreateForm] = useState<boolean>(false);
  const [newTitle, setNewTitle] = useState<string>('');
  const [newDescription, setNewDescription] = useState<string>('');
  const [newPriority, setNewPriority] =
    useState<InvestigationPriority>('medium');
  const [actionFeedback, setActionFeedback] = useState<{
    investigationId: string;
    message: string;
  } | null>(null);

  const isDemoMode = getActiveDataProviderMode() === 'demo';
  const storageKey = getInvestigationStorageKey(getActiveDataProviderMode());

  useEffect(() => {
    if (!alert) return;
    const loaded = loadInvestigationsFromStorage(undefined, storageKey);
    setInvestigations(loaded);
    setSelectedInvId(loaded[0]?.id ?? '');
    setShowCreateForm(false);
    setNewTitle(`Review: ${alert.description}`);
    setNewDescription(
      `Analyst review initiated from Wazuh rule #${alert.ruleId} on ${alert.agentName}.`,
    );
    setNewPriority(alert.severity);
    setActionFeedback(null);
  }, [alert, storageKey]);

  useEffect(() => {
    if (!alert) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [alert, onClose]);

  if (!alert) {
    return null;
  }

  const handleCreateFromAlert = (event: React.FormEvent) => {
    event.preventDefault();
    if (!newTitle.trim()) return;

    const { created, investigations: nextList } = createInvestigationRecord(
      {
        title: newTitle.trim(),
        description: newDescription.trim(),
        priority: newPriority,
        initialAlerts: [alert],
      },
      undefined,
      undefined,
      storageKey,
    );
    setInvestigations(nextList);
    setSelectedInvId(created.id);
    setShowCreateForm(false);
    setActionFeedback({
      investigationId: created.id,
      message: `Created investigation ${created.id} with this alert linked.`,
    });
  };

  const handleAddToExisting = () => {
    if (!selectedInvId) return;
    const { added, investigations: nextList } = addAlertToInvestigationRecord(
      selectedInvId,
      alert,
      undefined,
      undefined,
      storageKey,
    );
    setInvestigations(nextList);
    setActionFeedback({
      investigationId: selectedInvId,
      message: added
        ? `Alert linked to investigation ${selectedInvId}.`
        : `Alert is already linked to investigation ${selectedInvId}.`,
    });
  };

  const badge = SEVERITY_BADGE_STYLES[alert.severity];
  const severitySpec = NEXUS_SEVERITY_RANGES[alert.severity];
  const meta = alert.metadata;

  const hasWindowsDetails = Boolean(
    alert.windowsEventId ||
    meta.windowsChannel ||
    meta.windowsProvider ||
    meta.windowsComputer ||
    meta.windowsSeverity,
  );

  const hasContextMetadata = Boolean(
    meta.decoderName ||
    meta.location ||
    meta.managerName ||
    meta.ruleFiredTimes !== null ||
    meta.subjectUser ||
    meta.targetUser ||
    meta.logonType ||
    meta.processName ||
    meta.sourceIp ||
    meta.destinationIp ||
    meta.syscheckPath ||
    meta.syscheckEvent,
  );

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="alert-drawer-title"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/70 backdrop-blur-[2px] transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Right Slide-over Panel */}
      <aside className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-[#1f2d27] bg-[#0b110e] text-[#eef2f0] shadow-2xl">
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1b2722] bg-[#0e1512] px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-md border px-2.5 py-0.5 text-[11.5px] font-semibold ${badge.classes}`}
              >
                {badge.label}
              </span>
              <span className="inline-flex items-center rounded-md border border-[#24332c] bg-[#141d19] px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                Wazuh Level {alert.ruleLevel}
              </span>
              <span className="inline-flex items-center rounded-md border border-[#24332c] bg-[#141d19] px-2 py-0.5 font-mono text-[11px] text-[#b4c0bb]">
                Rule #{alert.ruleId}
              </span>
            </div>

            <h2
              id="alert-drawer-title"
              className="mt-2.5 text-[15.5px] font-semibold text-white leading-snug"
            >
              {alert.description}
            </h2>
            <p className="mt-1 font-mono text-[11px] text-[#7f8e88]">
              Event ID: {alert.id}
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close alert inspection drawer"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#1f2d27] bg-[#121a16] text-[#8f9e98] hover:border-[#2e4239] hover:text-white transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Body: Rule Metadata -> Event & Host Context -> Analytical Context & Triage */}
        <div className="flex-1 space-y-3.5 overflow-y-auto p-5">
          {/* 1. Rule Metadata */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
                <Shield className="h-3.5 w-3.5" />
                <span>Rule Metadata &amp; Classification</span>
              </div>
              <span className="font-mono text-[10.5px] text-[#75857f]">
                Wazuh Ruleset
              </span>
            </div>
            <div className="mt-2.5">
              <FieldRow
                label="NEXUS SOC Severity"
                value={`${severitySpec.label} (${severitySpec.ruleLevelLabel})`}
              />
              <FieldRow
                label="Wazuh Rule Level"
                value={`Level ${alert.ruleLevel}`}
                mono
              />
              <FieldRow label="Rule ID" value={alert.ruleId} mono />
              <FieldRow label="Rule Description" value={alert.description} />
              {meta.ruleFiredTimes !== null && (
                <FieldRow
                  label="Rule Fired Count"
                  value={meta.ruleFiredTimes}
                  mono
                />
              )}
            </div>

            {meta.ruleGroups.length > 0 && (
              <div className="mt-2.5 border-t border-[#18231e] pt-2.5">
                <span className="block text-[11px] text-[#7f8e88]">
                  Rule Groups
                </span>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {meta.ruleGroups.map((group) => (
                    <span
                      key={group}
                      className="rounded border border-[#25362e] bg-[#111916] px-2 py-0.5 font-mono text-[11px] text-[#b8c5c0]"
                    >
                      {group}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* 2. Event Timing & Source Agent */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
                <Clock className="h-3.5 w-3.5" />
                <span>Event Timing &amp; Originating Agent</span>
              </div>
              <span className="font-mono text-[10.5px] text-[#75857f]">
                Event Metadata
              </span>
            </div>
            <div className="mt-2.5">
              <FieldRow
                label={
                  preferences.timezoneMode === 'utc'
                    ? 'Event Time (UTC)'
                    : 'Event Time (America/Sao_Paulo · BRT)'
                }
                value={formatDisplayTimestamp(
                  alert.rawTimestamp ?? alert.timestamp,
                  preferences,
                )}
                mono
              />
              {alert.rawTimestamp && (
                <FieldRow
                  label={
                    isDemoMode
                      ? 'Raw Event Timestamp'
                      : 'Raw Indexer Timestamp'
                  }
                  value={alert.rawTimestamp}
                  mono
                />
              )}
              <FieldRow label="Agent Name" value={alert.agentName} mono />
              <FieldRow
                label="Agent ID"
                value={alert.agentId ?? 'Not reported in event'}
                mono
              />
              <FieldRow
                label="Agent IP"
                value={alert.agentIp ?? 'Not reported in event'}
                mono
              />
            </div>
          </section>

          {/* 3. Windows Event Telemetry */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
              <Cpu className="h-3.5 w-3.5" />
              <span>Windows Event Telemetry</span>
            </div>
            {hasWindowsDetails ? (
              <div className="mt-2.5">
                <FieldRow
                  label="Windows Event ID"
                  value={alert.windowsEventId ?? 'Not reported'}
                  mono
                />
                <FieldRow
                  label="Channel"
                  value={meta.windowsChannel}
                  mono
                />
                <FieldRow
                  label="Provider"
                  value={meta.windowsProvider}
                  mono
                />
                <FieldRow
                  label="Computer"
                  value={meta.windowsComputer}
                  mono
                />
                <FieldRow
                  label="Windows Severity"
                  value={meta.windowsSeverity}
                  mono
                />
              </div>
            ) : (
              <p className="mt-2 text-[12px] text-[#7a8a84]">
                No Windows EventChannel metadata reported for this event source.
              </p>
            )}
          </section>

          {/* 4. Normalized Event Metadata */}
          {hasContextMetadata && (
            <section className="soc-card-inner p-3.5">
              <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
                <FileCode2 className="h-3.5 w-3.5" />
                <span>Normalized Event Metadata</span>
              </div>
              <div className="mt-2.5">
                <FieldRow label="Decoder" value={meta.decoderName} mono />
                <FieldRow label="Log Source / Location" value={meta.location} mono />
                <FieldRow label="Wazuh Manager" value={meta.managerName} mono />
                <FieldRow label="Subject User" value={meta.subjectUser} mono />
                <FieldRow label="Target User" value={meta.targetUser} mono />
                <FieldRow label="Logon Type" value={meta.logonType} mono />
                <FieldRow label="Process" value={meta.processName} mono />
                <FieldRow label="Source IP" value={meta.sourceIp} mono />
                <FieldRow label="Destination IP" value={meta.destinationIp} mono />
                <FieldRow label="FIM Path" value={meta.syscheckPath} mono />
                <FieldRow label="FIM Action" value={meta.syscheckEvent} mono />
              </div>

              {meta.complianceStandards.length > 0 && (
                <div className="mt-2.5 border-t border-[#18231e] pt-2.5">
                  <span className="block text-[11px] text-[#7f8e88]">
                    Compliance Frameworks
                  </span>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {meta.complianceStandards.map((item) => (
                      <span
                        key={item}
                        className="rounded border border-[#24342d] bg-[#111916] px-2 py-0.5 font-mono text-[10.5px] text-[#9eb0a9]"
                      >
                        {item}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </section>
          )}

          {/* 5. Analytical Reference: MITRE ATT&CK */}
          <section className="soc-card-inner p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
                <Target className="h-3.5 w-3.5" />
                <span>MITRE ATT&amp;CK Mapping</span>
              </div>
              <span className="font-mono text-[10.5px] text-[#75857f]">
                Analytical Context
              </span>
            </div>
            {alert.mitre ? (
              <div className="mt-2.5 space-y-2.5">
                {alert.mitre.tactics.length > 0 && (
                  <div>
                    <span className="block text-[11px] text-[#7f8e88]">
                      Tactics
                    </span>
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {alert.mitre.tactics.map((tactic) => (
                        <span
                          key={tactic}
                          className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11.5px] font-medium text-emerald-300"
                        >
                          {tactic}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {alert.mitre.techniques.length > 0 && (
                  <div>
                    <span className="block text-[11px] text-[#7f8e88]">
                      Techniques
                    </span>
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {alert.mitre.techniques.map((technique, idx) => {
                        const techId = alert.mitre?.ids[idx];
                        return (
                          <span
                            key={`${technique}-${idx}`}
                            className="rounded border border-[#263830] bg-[#111916] px-2.5 py-0.5 text-[11.5px] text-[#d5e0dc]"
                          >
                            {technique}
                            {techId ? (
                              <span className="ml-1.5 font-mono text-[11px] text-emerald-400">
                                ({techId})
                              </span>
                            ) : null}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {alert.mitre.ids.length > 0 &&
                  alert.mitre.techniques.length === 0 && (
                    <FieldRow
                      label="Technique IDs"
                      value={alert.mitre.ids.join(', ')}
                      mono
                    />
                  )}
              </div>
            ) : (
              <p className="mt-2 text-[12px] text-[#7a8a84]">
                No MITRE ATT&amp;CK mapping reported for this rule.
              </p>
            )}
          </section>

          {/* 6. Investigation Triage Integration */}
          <section className="soc-card-inner p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11.5px] font-semibold uppercase tracking-wider text-emerald-400">
                <FolderPlus className="h-3.5 w-3.5" />
                <span>Investigation Triage</span>
              </div>
              <button
                type="button"
                onClick={() => setShowCreateForm((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 py-1.5 text-[11.5px] font-medium text-white hover:bg-[#1b4632] transition-colors"
              >
                <Plus className="h-3.5 w-3.5 text-emerald-300" />
                <span>Create Investigation</span>
              </button>
            </div>

            {showCreateForm && (
              <form
                onSubmit={handleCreateFromAlert}
                className="mt-3 space-y-2.5 rounded-lg border border-[#1f2f28] bg-[#0c1210] p-3"
              >
                <div>
                  <label
                    htmlFor="drawer-inv-title"
                    className="block text-[11px] text-[#85948f]"
                  >
                    Investigation Title
                  </label>
                  <input
                    id="drawer-inv-title"
                    type="text"
                    required
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    className="mt-1 h-8 w-full rounded border border-[#22322b] bg-[#111815] px-2.5 text-[12px] text-white focus:border-emerald-500/60 focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <div className="sm:col-span-2">
                    <label
                      htmlFor="drawer-inv-desc"
                      className="block text-[11px] text-[#85948f]"
                    >
                      Scope / Context
                    </label>
                    <input
                      id="drawer-inv-desc"
                      type="text"
                      value={newDescription}
                      onChange={(e) => setNewDescription(e.target.value)}
                      className="mt-1 h-8 w-full rounded border border-[#22322b] bg-[#111815] px-2.5 text-[12px] text-[#cfd9d5] focus:border-emerald-500/60 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="drawer-inv-priority"
                      className="block text-[11px] text-[#85948f]"
                    >
                      Priority
                    </label>
                    <select
                      id="drawer-inv-priority"
                      value={newPriority}
                      onChange={(e) =>
                        setNewPriority(e.target.value as InvestigationPriority)
                      }
                      className="mt-1 h-8 w-full rounded border border-[#22322b] bg-[#111815] px-2 text-[12px] text-white focus:border-emerald-500/60 focus:outline-none"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                </div>
                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setShowCreateForm(false)}
                    className="rounded border border-[#24342d] px-2.5 py-1 text-[11.5px] text-[#9aa8a2] hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="rounded border border-[#245940] bg-[#163a29] px-3 py-1 text-[11.5px] font-medium text-white hover:bg-[#1b4632]"
                  >
                    Save &amp; Link Alert
                  </button>
                </div>
              </form>
            )}

            {investigations.length > 0 && (
              <div className="mt-3 flex flex-col gap-2 border-t border-[#18231e] pt-3 sm:flex-row sm:items-center">
                <select
                  aria-label="Select existing investigation"
                  value={selectedInvId}
                  onChange={(e) => setSelectedInvId(e.target.value)}
                  className="h-8 flex-1 rounded-lg border border-[#22322b] bg-[#0c1210] px-2.5 text-[12px] text-[#d8e1dd] focus:border-emerald-500/60 focus:outline-none"
                >
                  {investigations.map((inv) => (
                    <option key={inv.id} value={inv.id}>
                      {inv.id} — {inv.title} ({inv.status})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleAddToExisting}
                  disabled={!selectedInvId}
                  className="inline-flex h-8 shrink-0 items-center justify-center rounded-lg border border-[#25362e] bg-[#111a16] px-3 text-[11.5px] font-medium text-emerald-300 hover:border-emerald-500/40 hover:text-emerald-200 disabled:opacity-50"
                >
                  Add to Case
                </button>
              </div>
            )}

            {actionFeedback && (
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1f4f38] bg-[#10241b] px-3 py-2 text-[11.5px] text-emerald-300">
                <span>{actionFeedback.message}</span>
                {onOpenInvestigation && (
                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      onOpenInvestigation(actionFeedback.investigationId);
                    }}
                    className="inline-flex items-center gap-1 font-semibold text-white hover:text-emerald-200"
                  >
                    <span>Open Investigation</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
};
