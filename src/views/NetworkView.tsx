import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Layers,
  Maximize2,
  Network,
  RefreshCw,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  CiscoRouterSvgIcon,
  CiscoSwitchSvgIcon,
  NexusShieldSvgIcon,
  ServerSvgIcon,
  WorkstationSvgIcon,
} from '../components/network/NetworkEquipmentIcons';
import { NetworkInspectorPanel } from '../components/network/NetworkInspectorPanel';
import {
  PLANNED_TOPOLOGY_LINKS,
  PLANNED_TOPOLOGY_NODES,
  PLANNED_VLANS,
  VIRTUAL_LAB_NETWORK_SEGMENT,
  VIRTUAL_LAB_STATIC_NODES,
  type NetworkViewMode,
  type VirtualLabStaticNode,
} from '../data/networkTopologies';
import { fetchNetworkLiveSnapshot } from '../services/socService';
import type {
  ConnectionStatus,
  MonitoredEndpointDetail,
  NetworkLiveApiResponse,
  TimeRangeOption,
} from '../types/soc';

interface NetworkViewProps {
  timeRange: TimeRangeOption;
  refreshSignal: number;
  onInspectEndpoint: (agentId: string) => void;
  onNavigateToAlertsForAgent: (agentName: string) => void;
}

const CANVAS_WIDTH = 900;
const CANVAS_HEIGHT = 580;
const MIN_ZOOM = 0.65;
const MAX_ZOOM = 1.75;
const ZOOM_STEP = 0.15;

function getAgentStatusColors(
  managerConnected: boolean,
  endpoint?: MonitoredEndpointDetail,
): { border: string; dot: string; label: string } {
  if (!managerConnected) {
    return {
      border: '#2b3a33',
      dot: '#71717a',
      label: 'Unverified',
    };
  }
  if (!endpoint) {
    return {
      border: '#2b3a33',
      dot: '#71717a',
      label: 'Not Found',
    };
  }
  switch (endpoint.status) {
    case 'active':
      return {
        border: '#22c55e',
        dot: '#34d399',
        label: 'Active',
      };
    case 'disconnected':
      return {
        border: '#ef4444',
        dot: '#f87171',
        label: 'Disconnected',
      };
    case 'pending':
      return {
        border: '#f59e0b',
        dot: '#fbbf24',
        label: 'Pending',
      };
    case 'never_connected':
      return {
        border: '#52525b',
        dot: '#71717a',
        label: 'Never Connected',
      };
  }
}

export const NetworkView: React.FC<NetworkViewProps> = ({
  timeRange,
  refreshSignal,
  onInspectEndpoint,
  onNavigateToAlertsForAgent,
}) => {
  const [mode, setMode] = useState<NetworkViewMode>('virtual-lab');
  const [selectedId, setSelectedId] = useState<string>('lab-manager');
  const [liveData, setLiveData] = useState<NetworkLiveApiResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const dragStateRef = useRef<{
    active: boolean;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
    moved: boolean;
  }>({
    active: false,
    startX: 0,
    startY: 0,
    originX: 0,
    originY: 0,
    moved: false,
  });

  const loadLiveNetwork = useCallback(async () => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const reqId = ++requestIdRef.current;

    setIsLoading(true);
    try {
      const response = await fetchNetworkLiveSnapshot(
        timeRange,
        controller.signal,
      );
      if (reqId !== requestIdRef.current || controller.signal.aborted) {
        return;
      }
      setLiveData(response);
    } catch {
      // Aborted requests are intentionally ignored so newer responses win.
    } finally {
      if (reqId === requestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, [timeRange]);

  useEffect(() => {
    void loadLiveNetwork();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [loadLiveNetwork, refreshSignal]);

  const handleSwitchMode = (nextMode: NetworkViewMode) => {
    setMode(nextMode);
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setSelectedId(nextMode === 'virtual-lab' ? 'lab-manager' : 'cisco-2911');
  };

  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handleZoomIn = () => {
    setZoom((prev) =>
      Math.min(MAX_ZOOM, Math.round((prev + ZOOM_STEP) * 100) / 100),
    );
  };

  const handleZoomOut = () => {
    setZoom((prev) =>
      Math.max(MIN_ZOOM, Math.round((prev - ZOOM_STEP) * 100) / 100),
    );
  };

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    dragStateRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      originX: pan.x,
      originY: pan.y,
      moved: false,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragStateRef.current.active) return;
    const dx = e.clientX - dragStateRef.current.startX;
    const dy = e.clientY - dragStateRef.current.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragStateRef.current.moved = true;
    }
    setPan({
      x: dragStateRef.current.originX + dx / zoom,
      y: dragStateRef.current.originY + dy / zoom,
    });
  };

  const handlePointerUp = () => {
    dragStateRef.current.active = false;
  };

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const handleNativeWheel = (event: WheelEvent) => {
      event.preventDefault();
      const delta = event.deltaY < 0 ? 0.1 : -0.1;
      setZoom((prev) =>
        Math.min(
          MAX_ZOOM,
          Math.max(MIN_ZOOM, Math.round((prev + delta) * 100) / 100),
        ),
      );
    };

    svgEl.addEventListener('wheel', handleNativeWheel, { passive: false });
    return () => {
      svgEl.removeEventListener('wheel', handleNativeWheel);
    };
  }, []);

  const selectEntity = (id: string) => {
    if (dragStateRef.current.moved) return;
    setSelectedId(id);
  };

  const managerConnection: ConnectionStatus = liveData?.managerConnection ?? {
    connected: false,
    label: 'Wazuh: Loading',
    detail: 'Connecting to Wazuh Manager API...',
    lastChecked: null,
  };

  const indexerConnection: ConnectionStatus = liveData?.indexerConnection ?? {
    connected: false,
    label: 'Indexer: Loading',
    detail: 'Connecting to Wazuh Indexer...',
    lastChecked: null,
  };

  const endpoints = useMemo(
    () => liveData?.endpoints ?? [],
    [liveData?.endpoints],
  );
  const agentAlertCounts = useMemo(
    () => liveData?.agentAlertCounts ?? {},
    [liveData?.agentAlertCounts],
  );

  const activeAgentCount = useMemo(
    () => endpoints.filter((ep) => ep.status === 'active').length,
    [endpoints],
  );
  const isDemoMode =
    managerConnection.state === 'demo' || indexerConnection.state === 'demo';

  const handleNodeKeyDown = (
    event: React.KeyboardEvent<SVGGElement>,
    id: string,
  ) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setSelectedId(id);
    }
  };

  const findEndpointForLabNode = (
    node: VirtualLabStaticNode,
  ): MonitoredEndpointDetail | undefined => {
    if (!node.matchAgentName) return undefined;
    const target = node.matchAgentName.toLowerCase();
    return endpoints.find((ep) => ep.name.toLowerCase() === target);
  };

  const transformString = `translate(${CANVAS_WIDTH / 2 + pan.x}, ${CANVAS_HEIGHT / 2 + pan.y
    }) scale(${zoom}) translate(${-CANVAS_WIDTH / 2}, ${-CANVAS_HEIGHT / 2})`;

  return (
    <div className="space-y-3.5">
      {/* Mode Switcher + Independent Telemetry Status Bar */}
      <section
        aria-label="Network Topology Mode Controls"
        className="soc-card p-4 sm:p-5"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Selectable View Switcher */}
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="tablist"
              aria-label="Network visualization modes"
              className="inline-flex rounded-lg border border-[#1f2d27] bg-[#0c1210] p-1"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'virtual-lab'}
                onClick={() => handleSwitchMode('virtual-lab')}
                className={`inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-[12.5px] font-medium transition-colors ${mode === 'virtual-lab'
                    ? 'border border-[#255d42] bg-[#163b29] text-white'
                    : 'text-[#8f9e98] hover:text-white'
                  }`}
              >
                <Network className="h-3.5 w-3.5 text-emerald-400" />
                <span>Virtual Lab · Operational</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={mode === 'planned'}
                onClick={() => handleSwitchMode('planned')}
                className={`inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-[12.5px] font-medium transition-colors ${mode === 'planned'
                    ? 'border border-[#255d42] bg-[#163b29] text-white'
                    : 'text-[#8f9e98] hover:text-white'
                  }`}
              >
                <Layers className="h-3.5 w-3.5 text-emerald-400" />
                <span>Planned Network · Packet Tracer</span>
              </button>
            </div>

            {mode === 'planned' ? (
              <span className="inline-flex items-center rounded-md border border-[#294335] bg-[#101e17] px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                Static Documented Design · Not Live Telemetry
              </span>
            ) : (
              <span className="inline-flex items-center rounded-md border border-[#24362e] bg-[#101915] px-2.5 py-1 font-mono text-[11px] text-[#b4c0bb]">
                Host-Only: {VIRTUAL_LAB_NETWORK_SEGMENT.cidr}
              </span>
            )}
          </div>

          {/* Right: Telemetry Scope Summary & Live Sync */}
          <div className="flex flex-wrap items-center gap-2">
            {mode === 'virtual-lab' ? (
              <>
                <span className="inline-flex h-8 items-center gap-2 rounded-lg border border-[#1e2a24] bg-[#0c1210] px-3 font-mono text-[11.5px] text-[#cfd9d5] tabular-nums">
                  <span
                    className={`h-2 w-2 rounded-full ${isDemoMode ? 'bg-sky-400' : managerConnection.connected ? 'bg-emerald-400' : 'bg-zinc-500'
                      }`}
                  />
                  {managerConnection.connected
                    ? isDemoMode
                      ? `${activeAgentCount} / ${endpoints.length} Simulated Hosts`
                      : `${activeAgentCount} / ${endpoints.length} Hosts Active`
                    : 'Hosts Unverified'}
                </span>

                <button
                  type="button"
                  onClick={() => void loadLiveNetwork()}
                  disabled={isLoading}
                  aria-label="Refresh network topology data"
                  className="soc-btn-secondary h-8 px-2.5 text-[11.5px]"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin text-emerald-400' : ''}`}
                  />
                  <span>{isDemoMode ? 'Refresh Dataset' : 'Sync Telemetry'}</span>
                </button>
              </>
            ) : (
              <span className="inline-flex h-8 items-center rounded-lg border border-[#1e2a24] bg-[#0c1210] px-3 font-mono text-[11.5px] text-[#98a6a0]">
                {PLANNED_VLANS.length} VLANs · {PLANNED_TOPOLOGY_NODES.length} Nodes (VLSM)
              </span>
            )}
          </div>
        </div>
      </section>

      {/* Main Split: Interactive Topology Canvas + Contextual Inspector */}
      <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-12">
        {/* Topology Canvas (8 cols) */}
        <section
          aria-label="Interactive Network Topology Canvas"
          className="soc-card relative overflow-hidden xl:col-span-8"
        >
          {/* Canvas Top Toolbar (Zoom / Pan / Reset) */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1b2722] bg-[#0c1210] px-4 py-2.5">
            <div className="text-[12px] text-[#98a6a0]">
              {mode === 'virtual-lab' ? (
                <span>
                  <strong className="font-semibold text-white">
                    {isDemoMode
                      ? 'Virtual Lab Reference Architecture'
                      : 'Operational Virtual Lab'}
                  </strong>{' '}
                  ·{' '}
                  {isDemoMode
                    ? 'Click any node to inspect lab addressing, original BFF topology & demo dataset alerts'
                    : 'Click any node to compare configured vs. reported IPs & live alerts'}
                </span>
              ) : (
                <span>
                  <strong className="font-semibold text-white">
                    Cisco Packet Tracer VLSM Architecture
                  </strong>{' '}
                  · Click router, switch, VLANs, or hosts to inspect static
                  design specs
                </span>
              )}
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={handleZoomOut}
                aria-label="Zoom out topology"
                title="Zoom out"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#1f2d27] bg-[#111815] text-[#b4c0bb] hover:border-[#2e4239] hover:text-white transition-colors"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <span className="w-11 text-center font-mono text-[11px] text-[#9aa8a2]">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={handleZoomIn}
                aria-label="Zoom in topology"
                title="Zoom in"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#1f2d27] bg-[#111815] text-[#b4c0bb] hover:border-[#2e4239] hover:text-white transition-colors"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={handleResetView}
                aria-label="Reset topology view"
                title="Reset zoom and pan"
                className="inline-flex h-7 items-center gap-1 rounded border border-[#1f2d27] bg-[#111815] px-2 text-[11px] font-medium text-[#b4c0bb] hover:border-[#2e4239] hover:text-white transition-colors"
              >
                <Maximize2 className="h-3 w-3 text-emerald-400" />
                <span>Reset</span>
              </button>
            </div>
          </div>

          {/* Interactive SVG Diagram */}
          <div className="relative h-[310px] sm:h-[460px] lg:h-[520px] xl:h-[560px] w-full bg-[#090e0c]">
            <svg
              ref={svgRef}
              viewBox={`0 0 ${CANVAS_WIDTH} ${CANVAS_HEIGHT}`}
              className="h-full w-full cursor-grab active:cursor-grabbing select-none touch-none"
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerLeave={handlePointerUp}
              role="img"
              aria-label={
                mode === 'virtual-lab'
                  ? 'Virtual Lab Host-Only operational network topology'
                  : 'Planned Cisco Packet Tracer Router-on-a-Stick topology'
              }
            >
              <defs>
                {/* Subtle technical grid */}
                <pattern
                  id="nexusNetworkGrid"
                  width="28"
                  height="28"
                  patternUnits="userSpaceOnUse"
                >
                  <path
                    d="M 28 0 L 0 0 0 28"
                    fill="none"
                    stroke="#14201b"
                    strokeWidth="0.8"
                  />
                  <circle cx="0" cy="0" r="0.9" fill="#1e3129" />
                </pattern>
              </defs>

              <rect
                width={CANVAS_WIDTH}
                height={CANVAS_HEIGHT}
                fill="url(#nexusNetworkGrid)"
              />

              <g transform={transformString}>
                {mode === 'planned' ? (
                  <>
                    {/* Planned Static Topology Links */}
                    {PLANNED_TOPOLOGY_LINKS.map((link) => {
                      const fromNode = PLANNED_TOPOLOGY_NODES.find(
                        (n) => n.id === link.from,
                      );
                      const toNode = PLANNED_TOPOLOGY_NODES.find(
                        (n) => n.id === link.to,
                      );
                      const toVlan = PLANNED_VLANS.find((v) => v.id === link.to);

                      const x1 = fromNode ? fromNode.x : 450;
                      const y1 = fromNode ? fromNode.y + 30 : 230;
                      const x2 = toNode
                        ? toNode.x
                        : toVlan
                          ? toVlan.x + toVlan.width / 2
                          : 450;
                      const y2 = toNode
                        ? toNode.y - 34
                        : toVlan
                          ? toVlan.y
                          : 325;

                      const midX = (x1 + x2) / 2;
                      const midY = (y1 + y2) / 2;
                      const pillWidth = link.isTrunk ? 196 : 114;

                      return (
                        <g key={link.id}>
                          <line
                            x1={x1}
                            y1={y1}
                            x2={x2}
                            y2={y2}
                            stroke={link.isTrunk ? '#34d399' : '#2a4a3b'}
                            strokeWidth={link.isTrunk ? 2.6 : 1.75}
                            strokeDasharray={link.isTrunk ? undefined : '5 3'}
                          />
                          <rect
                            x={midX - pillWidth / 2}
                            y={midY - 10}
                            width={pillWidth}
                            height="18"
                            rx="4"
                            fill="#0c1411"
                            stroke={link.isTrunk ? '#255d42' : '#1e2f27'}
                            strokeWidth="1"
                          />
                          <text
                            x={midX}
                            y={midY + 2.5}
                            textAnchor="middle"
                            className="fill-[#9eb4ab] font-mono text-[9.5px]"
                          >
                            {link.label}
                          </text>
                        </g>
                      );
                    })}

                    {/* Clickable VLAN Containers */}
                    {PLANNED_VLANS.map((vlan) => {
                      const isSelected = selectedId === vlan.id;
                      return (
                        <g
                          key={vlan.id}
                          role="button"
                          tabIndex={0}
                          aria-pressed={isSelected}
                          aria-label={`Inspect ${vlan.name} (${vlan.networkCidr})`}
                          onClick={() => selectEntity(vlan.id)}
                          onKeyDown={(e) => handleNodeKeyDown(e, vlan.id)}
                          className="cursor-pointer outline-none"
                        >
                          <rect
                            x={vlan.x}
                            y={vlan.y}
                            width={vlan.width}
                            height={vlan.height}
                            rx="12"
                            fill="#0d1512"
                            fillOpacity="0.92"
                            stroke={isSelected ? '#34d399' : '#22362d'}
                            strokeWidth={isSelected ? 2 : 1.25}
                          />
                          <text
                            x={vlan.x + 14}
                            y={vlan.y + 24}
                            className="fill-white text-[12.5px] font-semibold"
                          >
                            {vlan.name}
                          </text>
                          <text
                            x={vlan.x + 14}
                            y={vlan.y + 42}
                            className="fill-emerald-400 font-mono text-[10.5px]"
                          >
                            {vlan.networkCidr} · GW {vlan.gateway}
                          </text>
                          <line
                            x1={vlan.x + 14}
                            x2={vlan.x + vlan.width - 14}
                            y1={vlan.y + 54}
                            y2={vlan.y + 54}
                            stroke="#1c2b24"
                            strokeWidth="1"
                          />
                        </g>
                      );
                    })}

                    {/* Access Lines Inside VLAN Containers */}
                    {PLANNED_TOPOLOGY_NODES.filter(
                      (n) => n.vlanId !== undefined,
                    ).map((node) => {
                      const parentVlan = PLANNED_VLANS.find(
                        (v) => v.vlanId === node.vlanId,
                      );
                      if (!parentVlan) return null;
                      return (
                        <line
                          key={`inner-${node.id}`}
                          x1={node.x}
                          y1={parentVlan.y + 54}
                          x2={node.x}
                          y2={node.y - 36}
                          stroke="#254235"
                          strokeWidth="1.4"
                        />
                      );
                    })}

                    {/* Planned Equipment & Host Nodes */}
                    {PLANNED_TOPOLOGY_NODES.map((node) => {
                      const isSelected = selectedId === node.id;
                      const boxW = node.kind === 'router' || node.kind === 'switch' ? 196 : 122;
                      const boxH = node.kind === 'router' || node.kind === 'switch' ? 68 : 88;
                      return (
                        <g
                          key={node.id}
                          role="button"
                          tabIndex={0}
                          aria-pressed={isSelected}
                          aria-label={`Inspect ${node.name} (${node.subtitle})`}
                          onClick={() => selectEntity(node.id)}
                          onKeyDown={(e) => handleNodeKeyDown(e, node.id)}
                          className="cursor-pointer outline-none"
                        >
                          <rect
                            x={node.x - boxW / 2}
                            y={node.y - boxH / 2}
                            width={boxW}
                            height={boxH}
                            rx="10"
                            fill="#111916"
                            stroke={isSelected ? '#34d399' : '#253930'}
                            strokeWidth={isSelected ? 2.2 : 1.3}
                          />

                          {node.kind === 'router' ? (
                            <CiscoRouterSvgIcon x={node.x - 58} y={node.y} />
                          ) : node.kind === 'switch' ? (
                            <CiscoSwitchSvgIcon x={node.x - 58} y={node.y} />
                          ) : node.kind === 'server' ? (
                            <ServerSvgIcon x={node.x} y={node.y - 18} />
                          ) : (
                            <WorkstationSvgIcon x={node.x} y={node.y - 18} />
                          )}

                          {node.kind === 'router' || node.kind === 'switch' ? (
                            <>
                              <text
                                x={node.x - 24}
                                y={node.y - 4}
                                className="fill-white text-[13px] font-bold"
                              >
                                {node.name}
                              </text>
                              <text
                                x={node.x - 24}
                                y={node.y + 13}
                                className="fill-[#8fa39b] text-[10.5px]"
                              >
                                {node.subtitle}
                              </text>
                            </>
                          ) : (
                            <>
                              <text
                                x={node.x}
                                y={node.y + 13}
                                textAnchor="middle"
                                className="fill-white text-[10.5px] font-semibold"
                              >
                                {node.name}
                              </text>
                              <text
                                x={node.x}
                                y={node.y + 28}
                                textAnchor="middle"
                                className="fill-[#8fa39b] font-mono text-[9.5px]"
                              >
                                {node.subtitle}
                              </text>
                            </>
                          )}
                        </g>
                      );
                    })}
                  </>
                ) : (
                  <>
                    {/* Virtual Lab Operational Network Container */}
                    <rect
                      x="38"
                      y="328"
                      width="824"
                      height="218"
                      rx="14"
                      fill="#0b1310"
                      fillOpacity="0.88"
                      stroke="#1e3128"
                      strokeWidth="1.4"
                    />
                    <text
                      x="58"
                      y="354"
                      className="fill-emerald-400 font-mono text-[11.5px] font-semibold"
                    >
                      VirtualBox Host-Only Network ·{' '}
                      {VIRTUAL_LAB_NETWORK_SEGMENT.cidr} (Mask{' '}
                      {VIRTUAL_LAB_NETWORK_SEGMENT.subnetMask})
                    </text>

                    {/* Dashboard/BFF -> Manager & Dashboard/BFF -> Indexer Architectural Links */}
                    <line
                      x1="395"
                      y1="113"
                      x2="265"
                      y2="187"
                      stroke={
                        isDemoMode
                          ? '#2f4e5c'
                          : managerConnection.connected
                            ? '#34d399'
                            : '#3a4b44'
                      }
                      strokeWidth="2"
                      strokeDasharray={
                        isDemoMode
                          ? '5 4'
                          : managerConnection.connected
                            ? '7 5'
                            : undefined
                      }
                    >
                      {managerConnection.connected && !isDemoMode && (
                        <animate
                          attributeName="stroke-dashoffset"
                          from="24"
                          to="0"
                          dur="2.2s"
                          repeatCount="indefinite"
                        />
                      )}
                    </line>
                    <rect
                      x="244"
                      y="138"
                      width="158"
                      height="19"
                      rx="4"
                      fill="#0c1411"
                      stroke={isDemoMode ? '#214866' : '#1f332a'}
                    />
                    <text
                      x="323"
                      y="150.5"
                      textAnchor="middle"
                      className={`font-mono text-[9.5px] ${isDemoMode ? 'fill-sky-300/90' : 'fill-[#9eb4ab]'}`}
                    >
                      {isDemoMode
                        ? 'Lab BFF · REST :55000'
                        : 'BFF · REST API :55000'}
                    </text>

                    <line
                      x1="505"
                      y1="113"
                      x2="635"
                      y2="187"
                      stroke={
                        isDemoMode
                          ? '#2f4e5c'
                          : indexerConnection.connected
                            ? '#34d399'
                            : '#3a4b44'
                      }
                      strokeWidth="2"
                      strokeDasharray={isDemoMode ? '5 4' : '6 4'}
                    >
                      {indexerConnection.connected && !isDemoMode && (
                        <animate
                          attributeName="stroke-dashoffset"
                          from="20"
                          to="0"
                          dur="2.2s"
                          repeatCount="indefinite"
                        />
                      )}
                    </line>
                    <rect
                      x="498"
                      y="138"
                      width="160"
                      height="19"
                      rx="4"
                      fill="#0c1411"
                      stroke={isDemoMode ? '#214866' : '#1f332a'}
                    />
                    <text
                      x="578"
                      y="150.5"
                      textAnchor="middle"
                      className={`font-mono text-[9.5px] ${isDemoMode ? 'fill-sky-300/90' : 'fill-[#9eb4ab]'}`}
                    >
                      {isDemoMode
                        ? 'Lab BFF · SSH :19200'
                        : 'BFF · SSH Tunnel :19200'}
                    </text>

                    {/* Manager -> Indexer Data Pipeline */}
                    <line
                      x1="363"
                      y1="222"
                      x2="537"
                      y2="222"
                      stroke="#2a4a3b"
                      strokeWidth="1.6"
                      strokeDasharray="4 4"
                    />
                    <rect
                      x="398"
                      y="212"
                      width="104"
                      height="18"
                      rx="4"
                      fill="#0c1411"
                      stroke="#1e2f27"
                    />
                    <text
                      x="450"
                      y="224"
                      textAnchor="middle"
                      className="fill-[#8fa39b] font-mono text-[9px]"
                    >
                      wazuh-alerts-*
                    </text>

                    {/* Host-Only Bus from Wazuh Manager to Monitored Endpoints */}
                    <line
                      x1="245"
                      y1="258"
                      x2="245"
                      y2="304"
                      stroke={
                        isDemoMode
                          ? '#2e5746'
                          : managerConnection.connected
                            ? '#34d399'
                            : '#3a4b44'
                      }
                      strokeWidth="2"
                    />
                    <line
                      x1="170"
                      y1="304"
                      x2="730"
                      y2="304"
                      stroke={
                        isDemoMode
                          ? '#2e5746'
                          : managerConnection.connected
                            ? '#34d399'
                            : '#3a4b44'
                      }
                      strokeWidth="2"
                    />

                    {/* Drops to Each Endpoint */}
                    {VIRTUAL_LAB_STATIC_NODES.filter(
                      (n) =>
                        n.kind === 'endpoint-server' ||
                        n.kind === 'endpoint-workstation',
                    ).map((epNode) => {
                      const matched = findEndpointForLabNode(epNode);
                      const statusColors = getAgentStatusColors(
                        managerConnection.connected,
                        matched,
                      );
                      const isActive =
                        managerConnection.connected &&
                        matched?.status === 'active';

                      return (
                        <line
                          key={`drop-${epNode.id}`}
                          x1={epNode.x}
                          y1="304"
                          x2={epNode.x}
                          y2={epNode.y - 54}
                          stroke={statusColors.border}
                          strokeWidth="1.8"
                          strokeDasharray={isActive ? '6 4' : undefined}
                        >
                          {isActive && !isDemoMode && (
                            <animate
                              attributeName="stroke-dashoffset"
                              from="20"
                              to="0"
                              dur="2.4s"
                              repeatCount="indefinite"
                            />
                          )}
                        </line>
                      );
                    })}

                    {/* Render Virtual Lab Nodes */}
                    {VIRTUAL_LAB_STATIC_NODES.map((node) => {
                      const isSelected = selectedId === node.id;
                      const matched = findEndpointForLabNode(node);
                      const agentMetrics = matched
                        ? agentAlertCounts[matched.id]
                        : undefined;

                      const isEndpoint =
                        node.kind === 'endpoint-server' ||
                        node.kind === 'endpoint-workstation';

                      let strokeColor = '#253930';
                      let dotColor = '#71717a';
                      let badgeText = 'Unverified';

                      if (node.kind === 'dashboard') {
                        strokeColor =
                          managerConnection.connected ||
                            indexerConnection.connected
                            ? '#255d42'
                            : '#253930';
                        dotColor = isDemoMode ? '#38bdf8' : '#34d399';
                        badgeText = isDemoMode ? 'Demo Mode' : 'BFF Loopback';
                      } else if (node.kind === 'wazuh-manager') {
                        strokeColor = managerConnection.connected
                          ? '#22c55e'
                          : '#4b2126';
                        dotColor = isDemoMode
                          ? '#38bdf8'
                          : managerConnection.connected
                            ? '#34d399'
                            : '#f87171';
                        badgeText = isDemoMode
                          ? 'Demo Schema'
                          : managerConnection.connected
                            ? 'Connected'
                            : 'Offline';
                      } else if (node.kind === 'wazuh-indexer') {
                        strokeColor = indexerConnection.connected
                          ? '#22c55e'
                          : '#4b2126';
                        dotColor = isDemoMode
                          ? '#38bdf8'
                          : indexerConnection.connected
                            ? '#34d399'
                            : '#f87171';
                        badgeText = isDemoMode
                          ? 'Local Dataset'
                          : indexerConnection.connected
                            ? 'Connected'
                            : 'Offline';
                      } else {
                        const statusInfo = getAgentStatusColors(
                          managerConnection.connected,
                          matched,
                        );
                        strokeColor = statusInfo.border;
                        dotColor = statusInfo.dot;
                        badgeText =
                          isDemoMode && statusInfo.label === 'Active'
                            ? 'Active (Demo)'
                            : statusInfo.label;
                      }

                      const boxW =
                        node.kind === 'dashboard'
                          ? 250
                          : isEndpoint
                            ? 234
                            : 236;
                      const boxH = isEndpoint ? 114 : 70;
                      const iconX = node.x - boxW / 2 + 28;
                      const textX = node.x - boxW / 2 + 54;

                      return (
                        <g
                          key={node.id}
                          role="button"
                          tabIndex={0}
                          aria-pressed={isSelected}
                          aria-label={`Inspect ${node.name} (${badgeText})`}
                          onClick={() => selectEntity(node.id)}
                          onKeyDown={(e) => handleNodeKeyDown(e, node.id)}
                          className="cursor-pointer outline-none"
                        >
                          <rect
                            x={node.x - boxW / 2}
                            y={node.y - boxH / 2}
                            width={boxW}
                            height={boxH}
                            rx="11"
                            fill="#111916"
                            stroke={isSelected ? '#34d399' : strokeColor}
                            strokeWidth={isSelected ? 2.4 : 1.5}
                          />

                          {/* Node Icon */}
                          {node.kind === 'dashboard' ? (
                            <NexusShieldSvgIcon x={iconX} y={node.y} />
                          ) : node.kind === 'wazuh-manager' ||
                            node.kind === 'wazuh-indexer' ||
                            node.kind === 'endpoint-server' ? (
                            <ServerSvgIcon
                              x={iconX}
                              y={isEndpoint ? node.y - 24 : node.y}
                            />
                          ) : (
                            <WorkstationSvgIcon
                              x={iconX}
                              y={node.y - 24}
                            />
                          )}

                          {/* Node Title & Configured IP */}
                          <text
                            x={textX}
                            y={isEndpoint ? node.y - 30 : node.y - 6}
                            className="fill-white text-[12.5px] font-bold"
                          >
                            {node.name}
                          </text>

                          {!isEndpoint ? (
                            <>
                              <text
                                x={textX}
                                y={node.y + 11}
                                className="fill-[#8fa39b] font-mono text-[9.5px]"
                              >
                                {node.kind === 'wazuh-manager'
                                  ? '192.168.56.40 · API :55000'
                                  : node.kind === 'wazuh-indexer'
                                    ? '192.168.56.40 · Tunnel :19200'
                                    : isDemoMode
                                      ? 'Demo Mode · Lab BFF :3001'
                                      : 'BFF Loopback 127.0.0.1:3001'}
                              </text>
                              <circle
                                cx={node.x + boxW / 2 - 16}
                                cy={node.y - 16}
                                r="4"
                                fill={dotColor}
                              />
                            </>
                          ) : (
                            <>
                              <text
                                x={textX}
                                y={node.y - 13}
                                className="fill-[#98a6a0] font-mono text-[10px]"
                              >
                                Lab IP: {node.configuredIp}
                              </text>
                              <text
                                x={textX}
                                y={node.y + 4}
                                className="fill-emerald-300/90 font-mono text-[10px]"
                              >
                                {managerConnection.connected
                                  ? isDemoMode
                                    ? `Dataset IP: ${matched?.ip ?? '—'}`
                                    : `Reported: ${matched?.ip ?? '—'}`
                                  : 'Reported: —'}
                              </text>

                              {/* Status Pill Inside Endpoint Box (clean non-overlapping layout) */}
                              <circle
                                cx={node.x - boxW / 2 + 18}
                                cy={node.y + 33}
                                r="3.6"
                                fill={dotColor}
                              />
                              <text
                                x={node.x - boxW / 2 + 27}
                                y={node.y + 36.5}
                                className="fill-[#d4deda] text-[10px] font-medium"
                              >
                                {badgeText}
                                {matched ? ` #${matched.id}` : ''}
                              </text>

                              {/* Alert Count Pill */}
                              <rect
                                x={node.x + boxW / 2 - 78}
                                y={node.y + 21}
                                width="66"
                                height="22"
                                rx="5"
                                fill="#0c1310"
                                stroke="#23372e"
                              />
                              <text
                                x={node.x + boxW / 2 - 45}
                                y={node.y + 35.5}
                                textAnchor="middle"
                                className="fill-emerald-300 font-mono text-[10px] font-semibold"
                              >
                                {indexerConnection.connected
                                  ? `${(agentMetrics?.total ?? 0).toLocaleString('en-US')} alts`
                                  : '— alts'}
                              </text>
                            </>
                          )}
                        </g>
                      );
                    })}
                  </>
                )}
              </g>
            </svg>
          </div>
        </section>

        {/* Contextual Device / VLAN Information Panel (4 cols) */}
        <div className="xl:col-span-4">
          <NetworkInspectorPanel
            mode={mode}
            selectedId={selectedId}
            timeRange={timeRange}
            managerConnection={managerConnection}
            indexerConnection={indexerConnection}
            endpoints={endpoints}
            agentAlertCounts={agentAlertCounts}
            totalAlertsInRange={liveData?.totalAlertsInRange ?? null}
            onInspectEndpoint={onInspectEndpoint}
            onViewAgentAlerts={onNavigateToAlertsForAgent}
          />
        </div>
      </div>
    </div>
  );
};
