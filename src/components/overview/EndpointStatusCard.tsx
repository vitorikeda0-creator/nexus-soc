import React from 'react';
import { Monitor } from 'lucide-react';
import type { EndpointSummary } from '../../types/soc';

interface EndpointStatusCardProps {
  summary: EndpointSummary;
  connected: boolean;
  isDemoMode?: boolean;
}

export const EndpointStatusCard: React.FC<EndpointStatusCardProps> = ({
  summary,
  connected,
  isDemoMode = false,
}) => {
  const hasData = connected && summary.total !== null;
  const syncPercent =
    hasData && summary.syncPercentage !== null ? summary.syncPercentage : null;

  return (
    <section
      aria-label="Endpoint Status"
      className="soc-card flex h-full flex-col justify-between p-4"
    >
      {/* Header */}
      <div className="flex items-start gap-2.5">
        <Monitor className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
        <div>
          <h2 className="text-[15px] font-semibold text-white leading-snug">
            Endpoint Status
          </h2>
          <p className="text-[11.5px] text-[#7f8e88]">
            Agent health and synchronization
          </p>
        </div>
      </div>

      {/* 4 Sub-metric Boxes */}
      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-2 xl:grid-cols-4">
        {/* Total */}
        <div className="flex flex-col items-center justify-center rounded-lg border border-[#26352e] bg-[#161f1c] px-2 py-3.5 text-center">
          <span className="text-[11px] font-medium text-[#98a6a0] leading-tight">
            Total
          </span>
          <span className="mt-1.5 text-[22px] font-bold tracking-tight text-white tabular-nums leading-none">
            {hasData ? summary.total : '—'}
          </span>
        </div>

        {/* Active */}
        <div className="flex flex-col items-center justify-center rounded-lg border border-[#1d4632] bg-[#0f2419] px-2 py-3.5 text-center">
          <span className="text-[11px] font-medium text-[#98a6a0] leading-tight">
            Active
          </span>
          <span className="mt-1.5 text-[22px] font-bold tracking-tight text-emerald-400 tabular-nums leading-none">
            {hasData ? summary.active : '—'}
          </span>
        </div>

        {/* Disconnected */}
        <div
          className={`flex flex-col items-center justify-center rounded-lg border px-2 py-3.5 text-center ${
            hasData && (summary.disconnected ?? 0) > 0
              ? 'border-[#472125] bg-[#241416]'
              : 'border-[#26352e] bg-[#161f1c]'
          }`}
        >
          <span className="text-[11px] font-medium text-[#98a6a0] leading-tight">
            Disconnected
          </span>
          <span
            className={`mt-1.5 text-[22px] font-bold tracking-tight tabular-nums leading-none ${
              hasData && (summary.disconnected ?? 0) > 0
                ? 'text-red-400'
                : 'text-[#d4deda]'
            }`}
          >
            {hasData ? summary.disconnected : '—'}
          </span>
        </div>

        {/* Synchronized */}
        <div className="flex flex-col items-center justify-center rounded-lg border border-[#1d4632] bg-[#0f2419] px-2 py-3.5 text-center">
          <span className="text-[11px] font-medium text-[#98a6a0] leading-tight">
            Synchronized
          </span>
          <span className="mt-1.5 text-[19px] font-bold tracking-tight text-emerald-400 tabular-nums leading-none whitespace-nowrap">
            {hasData
              ? `${summary.synchronized ?? 0} / ${summary.total ?? 0}`
              : '— / —'}
          </span>
        </div>
      </div>

      {/* Sync Progress Bar Footer */}
      <div className="mt-4 pt-1">
        <div className="flex items-center gap-3">
          <div className="h-3 flex-1 overflow-hidden rounded-full border border-[#24322c] bg-[#18221e]">
            {syncPercent !== null && (
              <div
                className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-green-400 transition-all duration-300"
                style={{ width: `${Math.min(100, Math.max(0, syncPercent))}%` }}
              />
            )}
          </div>
          <span className="w-10 text-right font-mono text-[13px] font-semibold text-[#d4deda]">
            {syncPercent !== null ? `${syncPercent}%` : '—%'}
          </span>
        </div>
        <p className="mt-1.5 text-[11px] text-[#7a8a84]">
          {hasData
            ? isDemoMode
              ? 'Simulated agent state & policy sync from local demo dataset'
              : 'Agent status & configuration sync from Wazuh API (subject to manager keep-alive interval)'
            : 'Agent telemetry unavailable · Awaiting Wazuh integration'}
        </p>
      </div>
    </section>
  );
};
