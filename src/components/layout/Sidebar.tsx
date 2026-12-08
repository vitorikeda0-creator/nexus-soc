import React, { useEffect } from 'react';
import {
  AlertTriangle,
  Home,
  Monitor,
  Network,
  Search,
  Settings,
  X,
} from 'lucide-react';
import type { ConnectionStatus, NavigationTab } from '../../types/soc';
import { getConnectionPresentation } from '../../utils/connectionStatus';

interface SidebarProps {
  activeTab: NavigationTab;
  onSelectTab: (tab: NavigationTab) => void;
  connection: ConnectionStatus;
  indexerConnection: ConnectionStatus;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

interface NavItem {
  id: NavigationTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: Home },
  { id: 'alerts', label: 'Alerts', icon: AlertTriangle },
  { id: 'endpoints', label: 'Endpoints', icon: Monitor },
  { id: 'network', label: 'Network', icon: Network },
  { id: 'investigations', label: 'Investigations', icon: Search },
  { id: 'settings', label: 'Settings', icon: Settings },
];

/**
 * Generates deterministic coordinates for the flowing emerald dot-matrix wave
 * along the lower region of the sidebar, matching the official reference.
 */
const WAVE_DOTS = Array.from({ length: 18 }, (_, row) =>
  Array.from({ length: 28 }, (_, col) => {
    const x = col * 9;
    const progress = col / 27;
    const waveOffset = Math.sin(progress * Math.PI * 1.45 - 0.5) * 24;
    const diagonalRise = progress * -34;
    const y = 58 + row * 3.8 + waveOffset + diagonalRise;
    const distanceFromCenter = Math.abs(row - 8.5) / 8.5;
    const edgeFade = Math.sin(progress * Math.PI);
    const opacity = Math.max(0.03, (1 - distanceFromCenter) * (0.2 + edgeFade * 0.42));
    const radius = distanceFromCenter < 0.3 ? 1.1 : 0.75;
    return { key: `${row}-${col}`, x, y, opacity, radius };
  }),
).flat();

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  connection,
  indexerConnection,
  mobileOpen,
  onCloseMobile,
}) => {
  useEffect(() => {
    if (!mobileOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onCloseMobile();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [mobileOpen, onCloseMobile]);

  const handleNavigate = (tab: NavigationTab) => {
    onSelectTab(tab);
    onCloseMobile();
  };

  const isDemoMode =
    connection.state === 'demo' || indexerConnection.state === 'demo';
  const managerPres = getConnectionPresentation(connection, 'manager');
  const indexerPres = getConnectionPresentation(indexerConnection, 'indexer');

  const sidebarContent = (
    <div className="relative flex h-full w-[240px] flex-col justify-between overflow-hidden border-r border-[#18231e] bg-[#0a0f0d] select-none">
      {/* Top Branding + Navigation */}
      <div className="relative z-10 flex flex-col pt-5">
        <div className="flex items-center justify-between px-4 pb-6">
          <div className="flex items-center gap-3">
            {/* Standalone NEXUS SOC Emerald Shield Emblem */}
            <svg
              viewBox="0 0 32 32"
              className="h-9 w-9 shrink-0"
              fill="none"
              aria-hidden="true"
            >
              <path
                d="M16 2.75L5 7.1V15.4C5 22.1 9.7 28 16 30C22.3 28 27 22.1 27 15.4V7.1L16 2.75Z"
                fill="#0d3824"
                stroke="#22c55e"
                strokeWidth="2"
                strokeLinejoin="round"
              />
              <path
                d="M11.5 16L14.6 19.1L20.8 12.9"
                stroke="#4ade80"
                strokeWidth="2.15"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>

            <div className="min-w-0">
              <div className="text-[17.5px] font-bold tracking-tight text-white leading-tight">
                NEXUS SOC
              </div>
              <div className="text-[11px] font-normal text-[#83918c] truncate">
                Security Operations Center
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onCloseMobile}
            className="lg:hidden rounded-lg p-1.5 text-[#83918c] hover:bg-[#131c18] hover:text-white transition-colors"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="px-3 space-y-1.5" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`group relative flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-[13.5px] font-medium transition-colors duration-150 ${isActive
                  ? 'bg-gradient-to-r from-[#184630] via-[#153927] to-[#11291e] border border-[#255d42] text-white'
                  : 'border border-transparent text-[#98a6a0] hover:bg-[#111916] hover:text-white'
                  }`}
              >
                {isActive && (
                  <span
                    className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r bg-emerald-400"
                    aria-hidden="true"
                  />
                )}
                <Icon
                  className={`h-[17px] w-[17px] shrink-0 transition-colors ${isActive
                    ? 'text-emerald-400'
                    : 'text-[#83918c] group-hover:text-[#c0ccc7]'
                    }`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Flowing Emerald Wave Mesh + Bottom Connection Status Card */}
      <div className="relative pt-20 pb-4 px-3">
        <div
          className="pointer-events-none absolute inset-x-0 bottom-14 h-36 bg-[radial-gradient(ellipse_at_45%_55%,rgba(16,185,129,0.12),transparent_70%)]"
          aria-hidden="true"
        />
        <svg
          viewBox="0 0 240 130"
          className="pointer-events-none absolute bottom-14 left-0 w-full h-36"
          aria-hidden="true"
        >
          {WAVE_DOTS.map((dot) => (
            <circle
              key={dot.key}
              cx={dot.x}
              cy={dot.y}
              r={dot.radius}
              fill="#34d399"
              fillOpacity={dot.opacity}
            />
          ))}
        </svg>

        <div className="relative z-10 rounded-xl border border-[#1f2d27] bg-[#101714]/95 px-3 py-2.5">
          {isDemoMode ? (
            <div
              title={`${connection.detail} ${indexerConnection.detail}`}
              className="space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="h-2 w-2 shrink-0 rounded-full bg-sky-400" />
                  <span className="text-[12.5px] font-semibold text-[#eef2f0] leading-none">
                    Demo Mode
                  </span>
                </div>
                <span className="shrink-0 rounded border border-[#214866] bg-[#13293a] px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-300 leading-none">
                  30d
                </span>
              </div>
              <p className="pl-4 text-[11px] text-[#8b9a94] leading-snug">
                Local Wazuh-schema dataset
              </p>
              <p className="pl-4 font-mono text-[10px] text-[#6d7e77] leading-snug">
                No external lab connection
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              <div title={connection.detail}>
                <div className="flex items-center gap-2">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${managerPres.dotClass}`}
                  />
                  <span className="text-[12px] font-semibold text-[#eef2f0] leading-tight">
                    {connection.label}
                  </span>
                </div>
                <p className="mt-1 pl-4 text-[10.5px] text-[#83928c] leading-snug">
                  {managerPres.subtitle}
                </p>
              </div>

              <div
                title={indexerConnection.detail}
                className="border-t border-[#18231e] pt-2"
              >
                <div className="flex items-center gap-2">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${indexerPres.dotClass}`}
                  />
                  <span className="text-[12px] font-semibold text-[#eef2f0] leading-tight">
                    {indexerConnection.label}
                  </span>
                </div>
                <p className="mt-1 pl-4 text-[10.5px] text-[#83928c] leading-snug">
                  {indexerPres.subtitle}
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent sticky sidebar */}
      <aside className="hidden lg:block lg:sticky lg:top-0 lg:h-screen lg:shrink-0">
        {sidebarContent}
      </aside>

      {/* Tablet / Mobile slide-over drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm transition-opacity"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full">{sidebarContent}</aside>
        </div>
      )}
    </>
  );
};
