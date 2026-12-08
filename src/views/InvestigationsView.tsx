import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Clock,
  FilterX,
  FolderSearch,
  HardDrive,
  Monitor,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { CreateInvestigationModal } from '../components/investigations/CreateInvestigationModal';
import { InvestigationDetailWorkspace } from '../components/investigations/InvestigationDetailWorkspace';
import { useMonitoringPreferences } from '../context/PreferencesContext';
import {
  getSessionDemoDataset,
  initializeDemoInvestigationsStorage,
  resetDemoInvestigationsStorage,
} from '../demo';
import { getActiveDataProviderMode } from '../services/socService';
import type {
  InvestigationPriority,
  InvestigationRecord,
  InvestigationStatus,
  SecurityAlertRecord,
  TimeRangeOption,
} from '../types/soc';
import { formatDisplayTimestamp } from '../utils/timestampFormatter';
import {
  addAlertToInvestigationRecord,
  addAnalystNoteRecord,
  createInvestigationRecord,
  deleteInvestigationRecord,
  getInvestigationStorageKey,
  loadInvestigationsFromStorage,
  removeAlertFromInvestigationRecord,
  removeAnalystNoteRecord,
  updateInvestigationRecord,
  type CreateInvestigationInput,
} from '../utils/investigationStorage';

interface InvestigationsViewProps {
  timeRange: TimeRangeOption;
  initialInvestigationId?: string | null;
  onConsumeInitialInvestigationId?: () => void;
  onNavigateToAlertsForAgent?: (agentName: string) => void;
}

type PriorityFilterOption = 'all' | InvestigationPriority;
type StatusFilterOption = 'all' | InvestigationStatus;

const PRIORITY_STYLES: Record<InvestigationPriority, string> = {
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

export const InvestigationsView: React.FC<InvestigationsViewProps> = ({
  timeRange,
  initialInvestigationId = null,
  onConsumeInitialInvestigationId,
  onNavigateToAlertsForAgent,
}) => {
  const { preferences } = useMonitoringPreferences();
  const providerMode = getActiveDataProviderMode();
  const isDemoMode = providerMode === 'demo';
  const storageKey = getInvestigationStorageKey(providerMode);

  const loadModeInvestigations = () => {
    if (isDemoMode) {
      const storage =
        typeof window !== 'undefined' && window.localStorage
          ? window.localStorage
          : null;
      return initializeDemoInvestigationsStorage(
        getSessionDemoDataset().dataset,
        storage,
      );
    }
    return loadInvestigationsFromStorage(undefined, storageKey);
  };

  const [investigations, setInvestigations] = useState<InvestigationRecord[]>(
    () => loadModeInvestigations(),
  );
  const [selectedId, setSelectedId] = useState<string | null>(
    initialInvestigationId,
  );

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [priorityFilter, setPriorityFilter] =
    useState<PriorityFilterOption>('all');
  const [statusFilter, setStatusFilter] = useState<StatusFilterOption>('all');
  const [createModalOpen, setCreateModalOpen] = useState<boolean>(false);
  const [confirmRestoreDemo, setConfirmRestoreDemo] = useState<boolean>(false);

  useEffect(() => {
    setInvestigations(loadModeInvestigations());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [storageKey]);

  useEffect(() => {
    if (initialInvestigationId) {
      setInvestigations(loadModeInvestigations());
      setSelectedId(initialInvestigationId);
      if (onConsumeInitialInvestigationId) {
        onConsumeInitialInvestigationId();
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialInvestigationId, onConsumeInitialInvestigationId, storageKey]);

  const summary = useMemo(() => {
    let open = 0;
    let investigating = 0;
    let resolved = 0;
    for (const inv of investigations) {
      if (inv.status === 'open') open += 1;
      else if (inv.status === 'investigating') investigating += 1;
      else if (inv.status === 'resolved') resolved += 1;
    }
    return {
      total: investigations.length,
      open,
      investigating,
      resolved,
    };
  }, [investigations]);

  const filteredInvestigations = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return investigations.filter((inv) => {
      if (priorityFilter !== 'all' && inv.priority !== priorityFilter) {
        return false;
      }
      if (statusFilter !== 'all' && inv.status !== statusFilter) {
        return false;
      }
      if (query) {
        const alertMatches = inv.alertRefs.some(
          (ref) =>
            ref.description.toLowerCase().includes(query) ||
            ref.ruleId.toLowerCase().includes(query) ||
            ref.agentName.toLowerCase().includes(query),
        );
        const endpointMatches = inv.manualEndpoints.some((ep) =>
          ep.toLowerCase().includes(query),
        );
        const textMatches =
          inv.id.toLowerCase().includes(query) ||
          inv.title.toLowerCase().includes(query) ||
          inv.description.toLowerCase().includes(query);

        if (!textMatches && !alertMatches && !endpointMatches) {
          return false;
        }
      }
      return true;
    });
  }, [investigations, priorityFilter, searchQuery, statusFilter]);

  const selectedInvestigation = useMemo(
    () => investigations.find((inv) => inv.id === selectedId) ?? null,
    [investigations, selectedId],
  );

  const hasActiveFilters =
    searchQuery.trim() !== '' ||
    priorityFilter !== 'all' ||
    statusFilter !== 'all';

  const handleClearFilters = () => {
    setSearchQuery('');
    setPriorityFilter('all');
    setStatusFilter('all');
  };

  const handleCreate = (input: CreateInvestigationInput) => {
    const { created, investigations: updated } = createInvestigationRecord(
      input,
      undefined,
      undefined,
      storageKey,
    );
    setInvestigations(updated);
    setSelectedId(created.id);
  };

  const handleUpdate = (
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
  ) => {
    setInvestigations(
      updateInvestigationRecord(id, patch, undefined, undefined, storageKey),
    );
  };

  const handleAddAlert = (
    investigationId: string,
    alert: SecurityAlertRecord,
  ) => {
    const { investigations: updated } = addAlertToInvestigationRecord(
      investigationId,
      alert,
      undefined,
      undefined,
      storageKey,
    );
    setInvestigations(updated);
  };

  const handleRemoveAlert = (investigationId: string, refKey: string) => {
    setInvestigations(
      removeAlertFromInvestigationRecord(
        investigationId,
        refKey,
        undefined,
        undefined,
        storageKey,
      ),
    );
  };

  const handleAddNote = (investigationId: string, content: string) => {
    setInvestigations(
      addAnalystNoteRecord(
        investigationId,
        content,
        undefined,
        undefined,
        storageKey,
      ),
    );
  };

  const handleRemoveNote = (investigationId: string, noteId: string) => {
    setInvestigations(
      removeAnalystNoteRecord(
        investigationId,
        noteId,
        undefined,
        undefined,
        storageKey,
      ),
    );
  };

  const handleDelete = (investigationId: string) => {
    setInvestigations(
      deleteInvestigationRecord(investigationId, undefined, storageKey),
    );
    setSelectedId(null);
  };

  const handleRestoreDemoCases = () => {
    const storage =
      typeof window !== 'undefined' && window.localStorage
        ? window.localStorage
        : null;
    const restored = resetDemoInvestigationsStorage(
      getSessionDemoDataset().dataset,
      storage,
    );
    setInvestigations(restored);
    setSelectedId(null);
    setConfirmRestoreDemo(false);
  };

  if (selectedInvestigation) {
    return (
      <InvestigationDetailWorkspace
        investigation={selectedInvestigation}
        timeRange={timeRange}
        onBack={() => setSelectedId(null)}
        onUpdateInvestigation={handleUpdate}
        onAddAlert={handleAddAlert}
        onRemoveAlert={handleRemoveAlert}
        onAddNote={handleAddNote}
        onRemoveNote={handleRemoveNote}
        onDeleteInvestigation={handleDelete}
        onNavigateToAgentAlerts={onNavigateToAlertsForAgent}
      />
    );
  }

  return (
    <div className="space-y-3.5">
      {/* Row 1: Summary KPI Cards */}
      <section aria-label="Investigation Summary">
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2c3f37]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#26352e] bg-[#161f1c]">
              <FolderSearch className="h-5 w-5 text-[#b4c0bb]" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Total Investigations
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-white tabular-nums leading-tight">
                {summary.total}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                Saved locally in this browser
              </p>
            </div>
          </div>

          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2c3f37]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#5d421a] bg-[#2c2112]">
              <ShieldAlert className="h-5 w-5 text-amber-400" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Open Cases
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-amber-400 tabular-nums leading-tight">
                {summary.open}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                Awaiting analyst triage
              </p>
            </div>
          </div>

          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2c3f37]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#214866] bg-[#122534]">
              <Clock className="h-5 w-5 text-sky-400" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Investigating
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-sky-400 tabular-nums leading-tight">
                {summary.investigating}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                Active evidence review
              </p>
            </div>
          </div>

          <div className="soc-card flex items-center gap-3.5 px-4 py-3.5 transition-colors hover:border-[#2c3f37]">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#20543b] bg-[#11291e]">
              <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                Resolved
              </p>
              <div className="mt-0.5 text-[25px] font-bold tracking-tight text-emerald-400 tabular-nums leading-tight">
                {summary.resolved}
              </div>
              <p className="mt-0.5 text-[11px] text-[#7a8a84] truncate">
                Documented with conclusion
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Row 2: Search, Priority/Status Filters & New Investigation */}
      <section aria-label="Investigation Controls" className="soc-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-1 flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
            <div className="relative min-w-[220px] flex-1 sm:max-w-sm">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#7f8e88]" />
              <input
                id="inv-search-input"
                name="investigationSearch"
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search ID, title, endpoint, or rule ID..."
                aria-label="Search investigations"
                className="soc-input pl-9 pr-8"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear investigation search"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-[#7f8e88] hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <label
                htmlFor="inv-priority-filter"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                Priority
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="inv-priority-filter"
                  name="investigationPriorityFilter"
                  value={priorityFilter}
                  onChange={(e) =>
                    setPriorityFilter(e.target.value as PriorityFilterOption)
                  }
                  className="soc-select min-w-[135px]"
                >
                  <option value="all">All Priorities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>

            <div className="flex items-center gap-2">
              <label
                htmlFor="inv-status-filter"
                className="shrink-0 text-[11.5px] font-medium text-[#8a9993]"
              >
                Status
              </label>
              <div className="relative flex-1 sm:flex-initial">
                <select
                  id="inv-status-filter"
                  name="investigationStatusFilter"
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as StatusFilterOption)
                  }
                  className="soc-select min-w-[135px]"
                >
                  <option value="all">All Statuses</option>
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {hasActiveFilters && (
              <button
                type="button"
                onClick={handleClearFilters}
                className="soc-btn-secondary h-9"
              >
                <FilterX className="h-3.5 w-3.5 text-emerald-400" />
                <span>Clear Filters</span>
              </button>
            )}

            {isDemoMode &&
              (!confirmRestoreDemo ? (
                <button
                  type="button"
                  onClick={() => setConfirmRestoreDemo(true)}
                  className="soc-btn-secondary h-9"
                  title="Restore the default demonstration cases in demo browser storage"
                >
                  <RotateCcw className="h-3.5 w-3.5 text-emerald-400" />
                  <span>Restore Demo Cases</span>
                </button>
              ) : (
                <div className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#5b3d17] bg-[#2a1d0f] px-2.5 text-[11.5px]">
                  <span className="text-amber-200">Reset demo cases?</span>
                  <button
                    type="button"
                    onClick={handleRestoreDemoCases}
                    className="rounded bg-emerald-600/85 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-600"
                  >
                    Confirm
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmRestoreDemo(false)}
                    className="rounded px-1.5 py-0.5 text-[11px] text-[#cfd9d5] hover:text-white"
                  >
                    Cancel
                  </button>
                </div>
              ))}

            <button
              type="button"
              onClick={() => setCreateModalOpen(true)}
              className="soc-btn-primary h-9 text-[12.5px]"
            >
              <Plus className="h-4 w-4 text-emerald-300" />
              <span>New Investigation</span>
            </button>
          </div>
        </div>

        {/* Browser-local persistence notice */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#18231e] pt-2.5 text-[11px] text-[#7a8a84]">
          <span className="inline-flex items-center gap-1.5">
            <HardDrive className="h-3.5 w-3.5 text-emerald-400" />
            <span>
              {isDemoMode
                ? 'Demo investigations are stored locally in this browser (isolated demo storage v1) without affecting live-mode data.'
                : 'Investigations are local to this browser (versioned storage v1) and are not synchronized across computers.'}
            </span>
          </span>
          <span>Raw security logs and credentials are never stored locally.</span>
        </div>
      </section>

      {/* Row 3: Investigation Cases List */}
      {filteredInvestigations.length === 0 ? (
        <section className="soc-card px-5 py-12 text-center">
          <div className="mx-auto max-w-md">
            <p className="text-[14px] font-semibold text-[#d4deda]">
              {investigations.length === 0
                ? 'No Investigations Created Yet'
                : 'No Matching Investigations'}
            </p>
            <p className="mt-1.5 text-[12px] text-[#7a8a84]">
              {investigations.length === 0
                ? isDemoMode
                  ? 'Create an investigation above, restore the default demo cases, or inspect any alert in the Alerts module.'
                  : 'Create an investigation manually above, or inspect any real alert in the Alerts module and choose Create Investigation.'
                : '0 investigations matched your active search, priority, or status filters.'}
            </p>
            {investigations.length === 0 ? (
              <button
                type="button"
                onClick={() => setCreateModalOpen(true)}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-4 py-2 text-[12px] font-medium text-white hover:bg-[#1b4632]"
              >
                <Plus className="h-3.5 w-3.5 text-emerald-300" />
                <span>Create First Investigation</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={handleClearFilters}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-4 py-2 text-[12px] font-medium text-white hover:bg-[#1b4632]"
              >
                <FilterX className="h-3.5 w-3.5 text-emerald-300" />
                <span>Clear Active Filters</span>
              </button>
            )}
          </div>
        </section>
      ) : (
        <section aria-label="Investigation List" className="space-y-2.5">
          {filteredInvestigations.map((inv) => {
            const endpointNames = Array.from(
              new Set([
                ...inv.alertRefs.map((r) => r.agentName).filter(Boolean),
                ...inv.manualEndpoints,
              ]),
            );

            return (
              <article
                key={inv.id}
                tabIndex={0}
                onClick={() => setSelectedId(inv.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedId(inv.id);
                  }
                }}
                className="soc-card flex cursor-pointer flex-col gap-3 p-4 sm:p-5 transition-colors hover:border-emerald-500/40 focus-visible:border-emerald-500/60 lg:flex-row lg:items-center lg:justify-between"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-[#24362e] bg-[#0e1512] px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
                      {inv.id}
                    </span>
                    <span
                      className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold uppercase ${STATUS_STYLES[inv.status]}`}
                    >
                      {inv.status}
                    </span>
                    <span
                      className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold uppercase ${PRIORITY_STYLES[inv.priority]}`}
                    >
                      {inv.priority}
                    </span>
                    <span className="font-mono text-[11px] text-[#7f8e88]">
                      Updated:{' '}
                      {formatDisplayTimestamp(inv.updatedAt, preferences)}
                    </span>
                  </div>

                  <h3 className="mt-2 text-[15px] font-bold text-white">
                    {inv.title}
                  </h3>
                  {inv.description && (
                    <p className="mt-1 text-[12.5px] leading-relaxed text-[#a2b0aa] line-clamp-2">
                      {inv.description}
                    </p>
                  )}

                  {endpointNames.length > 0 && (
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <Monitor className="h-3.5 w-3.5 text-[#7f8e88]" />
                      {endpointNames.map((ep) => (
                        <span
                          key={ep}
                          className="rounded border border-[#24342d] bg-[#101714] px-2 py-0.5 font-mono text-[10.5px] text-[#cfd9d5]"
                        >
                          {ep}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-3 border-t border-[#18231e] pt-2.5 lg:border-t-0 lg:pt-0">
                  <div className="rounded-lg border border-[#1d2a24] bg-[#0e1512] px-3 py-1.5 text-center">
                    <span className="block font-mono text-[14px] font-bold text-white">
                      {inv.alertRefs.length}
                    </span>
                    <span className="block text-[10px] text-[#7f8e88]">
                      Alerts
                    </span>
                  </div>
                  <div className="rounded-lg border border-[#1d2a24] bg-[#0e1512] px-3 py-1.5 text-center">
                    <span className="block font-mono text-[14px] font-bold text-sky-300">
                      {inv.analystNotes.length}
                    </span>
                    <span className="block text-[10px] text-[#7f8e88]">
                      Notes
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedId(inv.id);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[12px] font-medium text-emerald-400 hover:border-emerald-500/45 hover:bg-[#15221c] hover:text-emerald-300 transition-colors"
                  >
                    <span>Open Case</span>
                    <span aria-hidden="true">→</span>
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      )}

      {/* Manual Investigation Creation Modal */}
      <CreateInvestigationModal
        open={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        onCreate={handleCreate}
      />
    </div>
  );
};
