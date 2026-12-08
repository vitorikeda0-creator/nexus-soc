import React from 'react';
import { Monitor, Server } from 'lucide-react';
import type {
  InfrastructureNode,
  InfrastructureOperationalStatus,
} from '../../types/soc';

interface InfrastructureStatusCardProps {
  nodes: InfrastructureNode[];
  isDemoMode?: boolean;
}

const STATUS_BADGE_MAP: Record<
  InfrastructureOperationalStatus,
  { label: string; dotClass: string; badgeClass: string }
> = {
  online: {
    label: 'Online',
    dotClass: 'bg-emerald-400',
    badgeClass: 'bg-[#0f291c] border-[#1d4c34] text-emerald-300',
  },
  offline: {
    label: 'Offline',
    dotClass: 'bg-red-400',
    badgeClass: 'bg-[#281518] border-[#4b2126] text-red-300',
  },
  unverified: {
    label: 'Unverified',
    dotClass: 'bg-zinc-500',
    badgeClass: 'bg-[#121916] border-[#26342e] text-[#a3b0ab]',
  },
};

function renderNodeIcon(type: InfrastructureNode['type']) {
  if (type === 'wazuh-server') {
    return <Server className="h-[18px] w-[18px] shrink-0 text-[#a5b5af]" />;
  }

  if (type === 'windows-server') {
    return (
      <svg
        viewBox="0 0 24 24"
        className="h-[18px] w-[18px] shrink-0 text-[#38bdf8]"
        fill="currentColor"
        aria-hidden="true"
      >
        <path d="M2 4.5L10.8 3.2V11.4H2V4.5ZM11.9 3.05L22 1.6V11.4H11.9V3.05ZM2 12.6H10.8V20.8L2 19.5V12.6ZM11.9 12.6H22V22.4L11.9 20.95V12.6Z" />
      </svg>
    );
  }

  return <Monitor className="h-[18px] w-[18px] shrink-0 text-[#a5b5af]" />;
}

export const InfrastructureStatusCard: React.FC<
  InfrastructureStatusCardProps
> = ({ nodes, isDemoMode = false }) => {
  return (
    <section
      aria-label="Infrastructure Status"
      className="soc-card flex h-full flex-col p-4"
    >
      {/* Header */}
      <div className="flex items-start gap-2.5">
        <Server className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
        <div>
          <h2 className="text-[15px] font-semibold text-white leading-snug">
            Infrastructure Status
          </h2>
          <p className="text-[11.5px] text-[#7f8e88]">
            Key components and services
          </p>
        </div>
      </div>

      {/* Asset List */}
      <div className="mt-3 flex-1 space-y-1.5">
        {nodes.map((node) => {
          const badge = STATUS_BADGE_MAP[node.status];
          return (
            <div
              key={node.id}
              className="soc-card-inner flex items-center justify-between gap-3 px-3.5 py-2 transition-colors hover:border-[#30433b]"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex h-5 w-5 shrink-0 items-center justify-center">
                  {renderNodeIcon(node.type)}
                </div>

                <div className="min-w-0">
                  <div className="flex flex-wrap items-baseline gap-x-2">
                    <span className="text-[13px] font-semibold text-white truncate">
                      {node.name}
                    </span>
                    {node.agentId && (
                      <span className="font-mono text-[10.5px] text-emerald-400/80">
                        #{node.agentId}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-[#8e9d97]">
                      {node.ipOrHost}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#75857f] sm:truncate">
                    {node.roleOrSubtitle}
                  </p>
                </div>
              </div>

              <span
                title={
                  node.statusNote ??
                  'Status will be verified once Wazuh integration is active'
                }
                className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${badge.badgeClass}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${badge.dotClass}`} />
                <span>{node.statusLabel ?? badge.label}</span>
              </span>
            </div>
          );
        })}
      </div>

      <p className="mt-2.5 text-[11px] text-[#7a8a84]">
        {isDemoMode
          ? 'Reference VirtualBox lab inventory · simulated host states from local dataset.'
          : 'Agent status reflects Wazuh Manager keep-alive telemetry (disconnection detection has a manager interval and does not equal full OS or service availability).'}
      </p>
    </section>
  );
};
