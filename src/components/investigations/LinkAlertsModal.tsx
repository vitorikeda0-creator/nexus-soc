import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Plus, RefreshCw, Search, X } from 'lucide-react';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import {
  fetchPaginatedAlerts,
  getActiveDataProviderMode,
} from '../../services/socService';
import type {
  ConnectionStatus,
  SecurityAlertRecord,
  SeverityLevel,
  TimeRangeOption,
} from '../../types/soc';
import { formatDisplayTimestamp } from '../../utils/timestampFormatter';

interface LinkAlertsModalProps {
  open: boolean;
  timeRange: TimeRangeOption;
  linkedRefKeys: Set<string>;
  onClose: () => void;
  onLinkAlert: (alert: SecurityAlertRecord) => void;
}

const SEVERITY_BADGES: Record<SeverityLevel, string> = {
  critical: 'bg-[#31171a] border-[#5b2429] text-red-300',
  high: 'bg-[#322211] border-[#5b3d17] text-amber-300',
  medium: 'bg-[#13293a] border-[#214866] text-sky-300',
  low: 'bg-[#122b20] border-[#1f4f38] text-emerald-300',
};

export const LinkAlertsModal: React.FC<LinkAlertsModalProps> = ({
  open,
  timeRange,
  linkedRefKeys,
  onClose,
  onLinkAlert,
}) => {
  const { preferences } = useMonitoringPreferences();
  const isDemoMode = getActiveDataProviderMode() === 'demo';
  const [searchInput, setSearchInput] = useState('');
  const [alerts, setAlerts] = useState<SecurityAlertRecord[]>([]);
  const [indexerConnection, setIndexerConnection] =
    useState<ConnectionStatus | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const loadCandidates = useCallback(
    async (queryText: string) => {
      abortControllerRef.current?.abort();
      const controller = new AbortController();
      abortControllerRef.current = controller;
      const reqId = ++requestIdRef.current;

      setIsLoading(true);
      try {
        const res = await fetchPaginatedAlerts(
          {
            range: timeRange,
            severity: 'all',
            agent: 'all',
            search: queryText.trim(),
            page: 1,
            pageSize: 15,
          },
          controller.signal,
        );
        if (reqId !== requestIdRef.current || controller.signal.aborted) {
          return;
        }
        setAlerts(res.alerts);
        setIndexerConnection(res.indexerConnection);
      } catch {
        // Ignore aborted searches when query changes
      } finally {
        if (reqId === requestIdRef.current) {
          setIsLoading(false);
        }
      }
    },
    [timeRange],
  );

  useEffect(() => {
    if (!open) {
      abortControllerRef.current?.abort();
      return;
    }
    const timer = window.setTimeout(() => {
      void loadCandidates(searchInput);
    }, 220);
    return () => {
      window.clearTimeout(timer);
      abortControllerRef.current?.abort();
    };
  }, [loadCandidates, open, searchInput]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [onClose, open]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="link-alerts-modal-title"
    >
      <div
        className="fixed inset-0 bg-black/75 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="soc-card relative z-10 flex max-h-[85vh] w-full max-w-3xl flex-col border-[#25362e] bg-[#0c1210] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#1b2722] px-5 py-4">
          <div>
            <h2
              id="link-alerts-modal-title"
              className="text-[15.5px] font-bold text-white"
            >
              {isDemoMode
                ? 'Link Security Alerts from Demo Dataset'
                : 'Link Security Alerts from Wazuh Indexer'}
            </h2>
            <p className="text-[11.5px] text-[#7f8e88]">
              {isDemoMode
                ? 'Local search on 30-day demonstration dataset · Attaches alert references to demo browser storage'
                : 'Read-only search on wazuh-alerts-* · Attaches alert references locally without modifying Wazuh events'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close link alerts modal"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#1f2d27] bg-[#121a16] text-[#8f9e98] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="border-b border-[#18231e] px-5 py-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#7f8e88]" />
            <input
              id="link-alerts-search"
              name="linkAlertsSearch"
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Filter alerts by description or rule ID..."
              aria-label="Filter alerts by description or rule ID"
              className="soc-input bg-[#111815] pl-9 pr-3 text-white placeholder-[#687771]"
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {isLoading ? (
            <p className="py-8 text-center text-[12.5px] text-[#7f8e88]">
              {isDemoMode
                ? 'Searching local demonstration dataset...'
                : 'Querying Wazuh Indexer...'}
            </p>
          ) : indexerConnection && !indexerConnection.connected ? (
            <div className="py-8 text-center">
              <p className="text-[13px] font-semibold text-[#d4deda]">
                {indexerConnection.label}
              </p>
              <p className="mt-1 text-[11.5px] text-[#7a8a84]">
                {indexerConnection.detail}
              </p>
              <button
                type="button"
                onClick={() => void loadCandidates(searchInput)}
                className="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-[#245940] bg-[#163a29] px-3 py-1.5 text-[12px] text-white"
              >
                <RefreshCw className="h-3.5 w-3.5 text-emerald-300" />
                <span>Retry</span>
              </button>
            </div>
          ) : alerts.length === 0 ? (
            <p className="py-8 text-center text-[12.5px] text-[#7f8e88]">
              0 alerts matched your query in the selected time range.
            </p>
          ) : (
            <div className="space-y-2">
              {alerts.map((alert) => {
                const key = alert.documentId ?? alert.id;
                const isLinked =
                  linkedRefKeys.has(key) || linkedRefKeys.has(alert.id);
                return (
                  <div
                    key={key}
                    className="flex flex-col gap-2 rounded-lg border border-[#1d2a24] bg-[#101714] p-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold capitalize ${SEVERITY_BADGES[alert.severity]}`}
                        >
                          {alert.severity}
                        </span>
                        <span className="font-mono text-[11px] text-[#8fa39b]">
                          Rule #{alert.ruleId} (L{alert.ruleLevel})
                        </span>
                        <span className="font-mono text-[11px] text-emerald-400/90">
                          {alert.agentName}
                        </span>
                        <span className="font-mono text-[11px] text-[#7f8e88]">
                          {formatDisplayTimestamp(
                            alert.rawTimestamp ?? alert.timestamp,
                            preferences,
                          )}
                        </span>
                      </div>
                      <p className="mt-1 text-[12.5px] font-medium text-[#e3ebe7]">
                        {alert.description}
                      </p>
                    </div>

                    <button
                      type="button"
                      disabled={isLinked}
                      onClick={() => onLinkAlert(alert)}
                      className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[11.5px] font-medium transition-colors ${isLinked
                          ? 'border-[#1f4f38] bg-[#10241b] text-emerald-400 opacity-80'
                          : 'border-[#245940] bg-[#163a29] text-white hover:bg-[#1b4632]'
                        }`}
                    >
                      {isLinked ? (
                        <>
                          <Check className="h-3.5 w-3.5" />
                          <span>Linked</span>
                        </>
                      ) : (
                        <>
                          <Plus className="h-3.5 w-3.5 text-emerald-300" />
                          <span>Link Alert</span>
                        </>
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
