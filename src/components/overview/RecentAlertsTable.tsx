import React from 'react';
import { ArrowRight, Bell, Eye } from 'lucide-react';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import type {
  ConnectionStatus,
  RecentAlertItem,
  SeverityLevel,
} from '../../types/soc';
import {
  formatDisplayTimestamp,
  getTimezoneShortLabel,
} from '../../utils/timestampFormatter';

interface RecentAlertsTableProps {
  alerts: RecentAlertItem[];
  indexerConnection: ConnectionStatus;
  isLoading?: boolean;
  onViewAll: () => void;
  onInspectAlert: (alert: RecentAlertItem) => void;
}

const SEVERITY_BADGE_CLASSES: Record<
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

function getEmptyStateCopy(
  indexerConnection: ConnectionStatus,
  isLoading: boolean,
): { title: string; description: string } {
  if (isLoading) {
    return {
      title: 'Loading Security Alerts...',
      description:
        indexerConnection.state === 'demo'
          ? 'Loading latest security events from the local demonstration dataset.'
          : 'Querying Wazuh Indexer (wazuh-alerts-*) for the latest security events in the selected time range.',
    };
  }

  if (indexerConnection.connected) {
    return {
      title: 'Zero Alerts in Selected Period',
      description:
        indexerConnection.state === 'demo'
          ? '0 demonstration alerts matched the selected time window.'
          : 'Wazuh Indexer is connected (wazuh-alerts-*), and 0 security events matched the selected time filter.',
    };
  }

  switch (indexerConnection.state) {
    case 'auth_error':
      return {
        title: 'Indexer Authentication Error',
        description: indexerConnection.detail,
      };
    case 'tls_error':
      return {
        title: 'Indexer TLS Verification Error',
        description: indexerConnection.detail,
      };
    case 'unconfigured':
      return {
        title: 'Wazuh Indexer Unconfigured',
        description:
          'Configure WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD, and WAZUH_INDEXER_CA_CERT_PATH in .env to query wazuh-alerts-*.',
      };
    default:
      return {
        title: 'No Data Available',
        description: indexerConnection.detail,
      };
  }
}

export const RecentAlertsTable: React.FC<RecentAlertsTableProps> = ({
  alerts,
  indexerConnection,
  isLoading = false,
  onViewAll,
  onInspectAlert,
}) => {
  const { preferences } = useMonitoringPreferences();
  const tzLabel = getTimezoneShortLabel(preferences.timezoneMode);
  const emptyState = getEmptyStateCopy(indexerConnection, isLoading);

  return (
    <section aria-label="Recent Alerts" className="soc-card overflow-hidden">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 pt-4 pb-3 sm:px-5">
        <div className="flex items-start gap-2.5">
          <Bell className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
          <div>
            <h2 className="text-[15px] font-semibold text-white leading-snug">
              Recent Alerts
            </h2>
            <p className="text-[11.5px] text-[#7f8e88]">
              Latest monitored-endpoint detections (excludes manager #000)
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={onViewAll}
          className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-emerald-400 hover:text-emerald-300 transition-colors"
        >
          <span>View All</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[740px] border-collapse text-left">
          <thead>
            <tr className="border-y border-[#1b2722] bg-[#0c1210] text-[11.5px] font-medium uppercase tracking-wider text-[#85948f]">
              <th className="py-2.5 pl-5 pr-4 w-[140px]">Severity</th>
              <th className="py-2.5 px-4 min-w-[240px]">Description</th>
              <th className="py-2.5 px-4 w-[150px] whitespace-nowrap">Agent</th>
              <th className="py-2.5 px-4 w-[210px] whitespace-nowrap">
                Time ({tzLabel})
              </th>
              <th className="py-2.5 px-4 w-[95px] whitespace-nowrap">Rule ID</th>
              <th className="py-2.5 pl-2 pr-5 w-[105px] text-right">
                Actions
              </th>
            </tr>
          </thead>

          {alerts.length > 0 && (
            <tbody className="divide-y divide-[#17201c] text-[13px]">
              {alerts.map((alert) => {
                const badge = SEVERITY_BADGE_CLASSES[alert.severity];
                return (
                  <tr
                    key={alert.id}
                    tabIndex={0}
                    onClick={() => onInspectAlert(alert)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onInspectAlert(alert);
                      }
                    }}
                    className="cursor-pointer transition-colors hover:bg-[#141c19]/80 focus-visible:bg-[#141c19]"
                  >
                    <td className="py-2.5 pl-5 pr-4 whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <span
                          className={`inline-flex min-w-[72px] items-center justify-center rounded-md border px-2.5 py-0.5 text-[11.5px] font-medium ${badge.classes}`}
                        >
                          {badge.label}
                        </span>
                        {alert.ruleLevel !== undefined && (
                          <span
                            title={`Wazuh rule.level ${alert.ruleLevel}`}
                            className="font-mono text-[10.5px] tabular-nums text-[#7f8e88]"
                          >
                            L{alert.ruleLevel}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-[#e3ebe7] font-medium">
                      {alert.description}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[12.5px] text-[#b4c0bb] whitespace-nowrap">
                      {alert.agent}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[12px] text-[#98a6a0] whitespace-nowrap tabular-nums">
                      {formatDisplayTimestamp(alert.timestamp, preferences)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[12.5px] text-[#b4c0bb] whitespace-nowrap tabular-nums">
                      {alert.eventId}
                    </td>
                    <td className="py-2.5 pl-2 pr-5 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectAlert(alert);
                        }}
                        aria-label={`Inspect rule ${alert.eventId} alert`}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[#22342c] bg-[#111a16] px-2.5 py-1 text-[11.5px] font-medium text-emerald-400 hover:border-emerald-500/40 hover:bg-[#15221c] hover:text-emerald-300 transition-colors"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          )}
        </table>
      </div>

      {alerts.length === 0 && (
        <div className="border-t border-[#17201c] px-5 py-7 text-center">
          <div className="mx-auto max-w-md">
            <p className="text-[13.5px] font-semibold text-[#d4deda]">
              {emptyState.title}
            </p>
            <p className="mt-1 text-[11.5px] text-[#7a8a84]">
              {emptyState.description}
            </p>
          </div>
        </div>
      )}
    </section>
  );
};
