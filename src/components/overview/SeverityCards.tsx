import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  ShieldAlert,
} from 'lucide-react';
import { NEXUS_SEVERITY_RANGES } from '../../config/severityClassification';
import type {
  AlertSeverityFilter,
  ConnectionStatus,
  SeverityLevel,
  SeveritySummary,
} from '../../types/soc';

interface SeverityCardsProps {
  summary: SeveritySummary;
  indexerConnection: ConnectionStatus;
  isLoading?: boolean;
  activeSeverity?: AlertSeverityFilter;
  onSelectSeverity?: (severity: SeverityLevel) => void;
}

interface SeverityCardConfig {
  key: SeverityLevel;
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  iconBoxClass: string;
  iconColorClass: string;
  activeBorderClass: string;
}

const CARD_CONFIGS: SeverityCardConfig[] = [
  {
    key: 'critical',
    title: 'Critical Alerts',
    icon: ShieldAlert,
    iconBoxClass: 'bg-[#2c1518] border-[#5c252a]',
    iconColorClass: 'text-red-400',
    activeBorderClass: 'border-red-500/60 bg-[#171213]',
  },
  {
    key: 'high',
    title: 'High Alerts',
    icon: AlertTriangle,
    iconBoxClass: 'bg-[#2c2112] border-[#5d421a]',
    iconColorClass: 'text-amber-400',
    activeBorderClass: 'border-amber-500/60 bg-[#171612]',
  },
  {
    key: 'medium',
    title: 'Medium Alerts',
    icon: Info,
    iconBoxClass: 'bg-[#122534] border-[#214866]',
    iconColorClass: 'text-sky-400',
    activeBorderClass: 'border-sky-500/60 bg-[#11181c]',
  },
  {
    key: 'low',
    title: 'Low Alerts',
    icon: CheckCircle2,
    iconBoxClass: 'bg-[#11291e] border-[#20543b]',
    iconColorClass: 'text-emerald-400',
    activeBorderClass: 'border-emerald-500/60 bg-[#101c16]',
  },
];

function getUnavailableSubtitle(
  indexerConnection: ConnectionStatus,
  isLoading: boolean,
): string {
  if (isLoading) {
    return 'Loading alert metrics...';
  }
  switch (indexerConnection.state) {
    case 'auth_error':
      return 'Auth failed · Wazuh Indexer';
    case 'tls_error':
      return 'TLS error · Wazuh Indexer';
    case 'unconfigured':
      return 'Unconfigured · Wazuh Indexer';
    case 'invalid_response':
      return 'Invalid payload · Wazuh Indexer';
    default:
      return 'Unavailable · Wazuh Indexer offline';
  }
}

export const SeverityCards: React.FC<SeverityCardsProps> = ({
  summary,
  indexerConnection,
  isLoading = false,
  activeSeverity,
  onSelectSeverity,
}) => {
  const unavailableCaption = getUnavailableSubtitle(
    indexerConnection,
    isLoading,
  );
  const isInteractive = Boolean(onSelectSeverity);

  return (
    <section aria-label="Security Summary">
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        {CARD_CONFIGS.map((card) => {
          const Icon = card.icon;
          const count = summary[card.key];
          const delta = summary.deltas[card.key];
          const hasValue = indexerConnection.connected && count !== null;
          const rangeSpec = NEXUS_SEVERITY_RANGES[card.key];
          const isSelected = isInteractive && activeSeverity === card.key;
          const cardClasses = `soc-card flex w-full items-center gap-3.5 px-4 py-3.5 text-left transition-colors ${isSelected
              ? card.activeBorderClass
              : 'hover:border-[#2c3f37]'
            } ${isInteractive ? 'cursor-pointer' : ''}`;

          const cardInner = (
            <>
              <div
                className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${card.iconBoxClass}`}
              >
                <Icon className={`h-5 w-5 ${card.iconColorClass}`} />
              </div>

              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[12.5px] font-medium text-[#d4deda] truncate">
                    {card.title}
                  </p>
                  {isSelected && (
                    <span className="shrink-0 rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[9.5px] font-semibold uppercase tracking-wide text-emerald-300">
                      Filtered
                    </span>
                  )}
                </div>

                <div className="mt-0.5 text-[25px] font-bold tracking-tight text-white tabular-nums leading-tight">
                  {hasValue ? count.toLocaleString('en-US') : '—'}
                </div>

                {hasValue ? (
                  delta !== null ? (
                    <p className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[#83918c]">
                      <span
                        className={
                          delta > 0
                            ? 'text-red-400'
                            : delta < 0
                              ? 'text-emerald-400'
                              : 'text-[#98a6a0]'
                        }
                      >
                        {delta > 0 ? `▲ +${delta}` : delta < 0 ? `▼ ${delta}` : '— 0'}
                      </span>
                      <span>(vs. previous period)</span>
                    </p>
                  ) : (
                    <p className="mt-0.5 font-mono text-[11px] text-[#83918c] truncate">
                      {rangeSpec.ruleLevelLabel}
                    </p>
                  )
                ) : (
                  <p
                    title={indexerConnection.detail}
                    className="mt-0.5 text-[11px] text-[#7a8a84] truncate"
                  >
                    {unavailableCaption}
                  </p>
                )}
              </div>
            </>
          );

          if (onSelectSeverity) {
            return (
              <button
                key={card.key}
                type="button"
                aria-pressed={isSelected}
                onClick={() => onSelectSeverity(card.key)}
                title={`Filter alerts by ${card.title.replace(' Alerts', '')} (${rangeSpec.ruleLevelLabel})`}
                className={cardClasses}
              >
                {cardInner}
              </button>
            );
          }

          return (
            <div key={card.key} className={cardClasses}>
              {cardInner}
            </div>
          );
        })}
      </div>
    </section>
  );
};
