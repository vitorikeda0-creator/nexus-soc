import React, { useEffect, useRef, useState } from 'react';
import { Calendar, ChevronDown, Menu, RefreshCw } from 'lucide-react';
import type {
  ConnectionStatus,
  NavigationTab,
  TimeRangeOption,
} from '../../types/soc';
import { getConnectionPresentation } from '../../utils/connectionStatus';

interface HeaderProps {
  activeTab: NavigationTab;
  timeRange: TimeRangeOption;
  onChangeTimeRange: (range: TimeRangeOption) => void;
  connection: ConnectionStatus;
  indexerConnection: ConnectionStatus;
  isRefreshing: boolean;
  onRefresh: () => void;
  onOpenMobileMenu: () => void;
}

const TAB_TITLES: Record<NavigationTab, { title: string; subtitle: string }> = {
  overview: {
    title: 'Overview',
    subtitle: 'Security Operations Center',
  },
  alerts: {
    title: 'Alerts',
    subtitle: 'Security Event Monitoring & Triage',
  },
  endpoints: {
    title: 'Endpoints',
    subtitle: 'Wazuh Agent Inventory & Health',
  },
  network: {
    title: 'Network',
    subtitle: 'VLAN Segmentation & Topology',
  },
  investigations: {
    title: 'Investigations',
    subtitle: 'Threat Hunting & Case Analysis',
  },
  settings: {
    title: 'Settings',
    subtitle: 'Platform Configuration & Integration',
  },
};

const TIME_RANGE_OPTIONS: { value: TimeRangeOption; label: string }[] = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
];

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  timeRange,
  onChangeTimeRange,
  connection,
  indexerConnection,
  isRefreshing,
  onRefresh,
  onOpenMobileMenu,
}) => {
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        dropdownRef.current &&
        !dropdownRef.current.contains(event.target as Node)
      ) {
        setDropdownOpen(false);
      }
    };

    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setDropdownOpen(false);
      }
    };

    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, []);

  const currentTabMeta = TAB_TITLES[activeTab];
  const activeRangeLabel =
    TIME_RANGE_OPTIONS.find((opt) => opt.value === timeRange)?.label ??
    'Last 24 hours';
  const isDemoMode =
    connection.state === 'demo' || indexerConnection.state === 'demo';

  return (
    <header className="px-4 pt-4 pb-1 sm:px-6 lg:px-7">
      <div className="mx-auto flex max-w-[1560px] flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        {/* Left: Mobile Drawer Trigger + Accent Bar + Page Title */}
        <div className="flex items-center gap-3.5 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="lg:hidden inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#1d2823] bg-[#101614] text-[#9aa7a2] hover:border-[#2d3e37] hover:text-white transition-colors"
            aria-label="Open navigation menu"
          >
            <Menu className="h-5 w-5" />
          </button>

          <span
            className="h-9 w-[3px] shrink-0 rounded-full bg-emerald-500"
            aria-hidden="true"
          />

          <div className="min-w-0">
            <h1 className="text-[22px] sm:text-[24px] font-bold tracking-tight text-white leading-none truncate">
              {currentTabMeta.title}
            </h1>
            <p className="mt-1.5 text-[12px] text-[#7f8e88] truncate">
              {currentTabMeta.subtitle}
            </p>
          </div>
        </div>

        {/* Right: Time Range Selector, Wazuh Status Pill, Refresh Control */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Time Range Dropdown */}
          <div className="relative" ref={dropdownRef}>
            <button
              type="button"
              onClick={() => setDropdownOpen((prev) => !prev)}
              aria-haspopup="listbox"
              aria-expanded={dropdownOpen}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#1e2a24] bg-[#101614] px-3 text-[12.5px] font-medium text-[#d8e1dd] hover:border-[#2c3e36] hover:bg-[#131b18] transition-colors"
            >
              <Calendar className="h-3.5 w-3.5 text-[#8c9c96]" />
              <span>{activeRangeLabel}</span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-[#7e8d87] transition-transform duration-150 ${dropdownOpen ? 'rotate-180' : ''
                  }`}
              />
            </button>

            {dropdownOpen && (
              <div
                role="listbox"
                aria-label="Select time range"
                className="absolute left-0 sm:left-auto sm:right-0 z-30 mt-1.5 w-44 rounded-lg border border-[#1f2c26] bg-[#101714] py-1 shadow-xl"
              >
                {TIME_RANGE_OPTIONS.map((option) => {
                  const selected = option.value === timeRange;
                  return (
                    <button
                      key={option.value}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onClick={() => {
                        onChangeTimeRange(option.value);
                        setDropdownOpen(false);
                      }}
                      className={`flex w-full items-center justify-between px-3 py-2 text-left text-[12.5px] transition-colors ${selected
                        ? 'bg-emerald-500/15 text-emerald-300 font-medium'
                        : 'text-[#b7c2bd] hover:bg-[#17211d] hover:text-white'
                        }`}
                    >
                      <span>{option.label}</span>
                      {selected && (
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Data Source Status Pill(s) */}
          {isDemoMode ? (
            <div
              title="Running in standalone browser Demo Mode with a local deterministic 30-day Wazuh-schema dataset. No external Wazuh Manager or Indexer connection is active."
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#1f3440] bg-[#0e171c] px-3 text-[12px] font-medium"
            >
              <span className="h-2 w-2 shrink-0 rounded-full bg-sky-400" />
              <span className="text-[#eef2f0]">Demo Mode</span>
              <span className="text-[#4a626e]" aria-hidden="true">
                ·
              </span>
              <span className="font-mono text-[11.5px] text-sky-300/95">
                Local Dataset (30d)
              </span>
            </div>
          ) : (
            <>
              {/* Wazuh Manager Connection Status Pill */}
              <div
                title={connection.detail}
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#1e2a24] bg-[#101614] px-3.5 text-[12.5px] font-medium"
              >
                <span
                  className={`h-2 w-2 rounded-full ${getConnectionPresentation(connection, 'manager').dotClass
                    }`}
                />
                <span
                  className={
                    connection.connected ? 'text-[#e3ebe7]' : 'text-[#b6c0bc]'
                  }
                >
                  {connection.label}
                </span>
              </div>

              {/* Wazuh Indexer Connection Status Pill */}
              <div
                title={indexerConnection.detail}
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-[#1e2a24] bg-[#101614] px-3.5 text-[12.5px] font-medium"
              >
                <span
                  className={`h-2 w-2 rounded-full ${getConnectionPresentation(indexerConnection, 'indexer').dotClass
                    }`}
                />
                <span
                  className={
                    indexerConnection.connected
                      ? 'text-[#e3ebe7]'
                      : 'text-[#b6c0bc]'
                  }
                >
                  {indexerConnection.label}
                </span>
              </div>
            </>
          )}

          {/* Refresh Button */}
          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            aria-label={`Refresh ${currentTabMeta.title.toLowerCase()} data`}
            title={
              connection.state === 'demo'
                ? `Re-evaluate local demo dataset for ${currentTabMeta.title}`
                : `Refresh ${currentTabMeta.title} view`
            }
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#1e2a24] bg-[#101614] text-[#98a6a0] hover:border-[#2e4037] hover:bg-[#131b18] hover:text-white disabled:opacity-60 transition-colors"
          >
            <RefreshCw
              className={`h-4 w-4 ${isRefreshing ? 'animate-spin text-emerald-400' : ''}`}
            />
          </button>
        </div>
      </div>
    </header>
  );
};
