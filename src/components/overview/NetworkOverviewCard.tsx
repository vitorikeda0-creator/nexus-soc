import React from 'react';
import {
  ArrowLeftRight,
  Monitor,
  Network,
  Server,
  Users,
} from 'lucide-react';
import type { PlannedVlan } from '../../types/soc';

interface NetworkOverviewCardProps {
  vlans: PlannedVlan[];
}

function renderVlanIcon(iconType: PlannedVlan['iconType']) {
  if (iconType === 'servers') {
    return <Server className="h-[16px] w-[16px] shrink-0 text-[#a5b5af]" />;
  }
  if (iconType === 'users') {
    return <Monitor className="h-[16px] w-[16px] shrink-0 text-emerald-400" />;
  }
  return <Users className="h-[16px] w-[16px] shrink-0 text-emerald-400" />;
}

export const NetworkOverviewCard: React.FC<NetworkOverviewCardProps> = ({
  vlans,
}) => {
  return (
    <section
      aria-label="Network Overview"
      className="soc-card flex h-full flex-col justify-between p-4"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-start gap-2.5">
          <Network className="mt-0.5 h-[18px] w-[18px] shrink-0 text-emerald-400" />
          <div>
            <h2 className="text-[15px] font-semibold text-white leading-snug">
              Network Overview
            </h2>
            <p className="text-[11.5px] text-[#7f8e88]">
              Planned topology and VLAN segmentation
            </p>
          </div>
        </div>

        <span className="inline-flex items-center rounded-md border border-[#22382d] bg-[#111f18] px-2 py-0.5 text-[11px] font-medium text-emerald-300/90">
          Static Plan · Packet Tracer
        </span>
      </div>

      {/* Topology Diagram */}
      <div className="my-3.5 flex flex-col items-center">
        {/* Core Switch / Router Node */}
        <div
          title="Planned L3 Switch / Router (Packet Tracer VLSM)"
          className="flex h-10 w-11 items-center justify-center rounded-lg border border-emerald-500/45 bg-[#10291e] text-emerald-400"
        >
          <ArrowLeftRight className="h-4 w-4" />
        </div>

        {/* Mathematically aligned CSS connector tree for 3-across grid on sm+ */}
        <div className="hidden sm:block w-full" aria-hidden="true">
          <div className="mx-auto h-3.5 w-[1.5px] bg-emerald-500/65" />
          <div className="relative mx-auto h-[1.5px] w-[66.6667%] bg-emerald-500/65" />
          <div className="grid w-full grid-cols-3 gap-2.5">
            {vlans.map((vlan) => (
              <div key={vlan.id} className="flex flex-col items-center">
                <div className="h-3.5 w-[1.5px] bg-emerald-500/65" />
                <div className="h-0 w-0 border-x-[4px] border-t-[5px] border-x-transparent border-t-emerald-400/90" />
              </div>
            ))}
          </div>
        </div>

        {/* Mobile vertical stem */}
        <div
          className="sm:hidden h-4 w-[1.5px] bg-emerald-500/60"
          aria-hidden="true"
        />

        {/* VLAN Cards */}
        <div className="mt-1 grid w-full grid-cols-1 gap-2.5 sm:grid-cols-3">
          {vlans.map((vlan) => (
            <div
              key={vlan.id}
              className="soc-card-inner flex flex-col justify-center px-3 py-3 transition-colors hover:border-[#30433b]"
            >
              <div className="flex items-center gap-2">
                {renderVlanIcon(vlan.iconType)}
                <span className="text-[13px] font-semibold text-white leading-tight">
                  {vlan.vlanLabel}
                </span>
              </div>

              <div className="mt-1.5 text-[11.5px] font-medium text-[#adbab4] truncate">
                {vlan.name}
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-[#83918c]">
                {vlan.subnet}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Explicit Planning Disclaimer */}
      <p className="text-[11px] text-[#75857f]">
        Reference VLSM topology designed in Cisco Packet Tracer (static documentation, not live telemetry).
      </p>
    </section>
  );
};
