import React, { useCallback, useEffect, useState } from 'react';
import { Header } from './components/layout/Header';
import { Sidebar } from './components/layout/Sidebar';
import {
  PreferencesProvider,
  useMonitoringPreferences,
} from './context/PreferencesContext';
import { useSocOverview } from './hooks/useSocOverview';
import { getActiveDataProviderMode } from './services/socService';
import type { ConnectionStatus, NavigationTab } from './types/soc';
import { AlertsView } from './views/AlertsView';
import { EndpointsView } from './views/EndpointsView';
import { InvestigationsView } from './views/InvestigationsView';
import { NetworkView } from './views/NetworkView';
import { OverviewView } from './views/OverviewView';
import { SettingsView } from './views/SettingsView';

const AppShell: React.FC = () => {
  const { preferences } = useMonitoringPreferences();

  const [activeTab, setActiveTab] = useState<NavigationTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState<number>(0);
  const [alertsAgentPreset, setAlertsAgentPreset] = useState<string | null>(
    null,
  );
  const [endpointIdPreset, setEndpointIdPreset] = useState<string | null>(null);
  const [investigationIdPreset, setInvestigationIdPreset] = useState<
    string | null
  >(null);

  const { data, timeRange, setTimeRange, isRefreshing, refresh } =
    useSocOverview(preferences.defaultTimeRange);

  const handleGlobalRefresh = useCallback(() => {
    if (isRefreshing) {
      return;
    }
    refresh();
    setRefreshSignal((prev) => prev + 1);
  }, [isRefreshing, refresh]);

  // Controlled auto-refresh respecting interval preference, visibility, and in-flight guard
  useEffect(() => {
    if (!preferences.autoRefreshEnabled) {
      return;
    }

    const intervalMs = preferences.refreshIntervalSeconds * 1000;
    const timer = window.setInterval(() => {
      if (
        typeof document !== 'undefined' &&
        document.visibilityState === 'hidden'
      ) {
        return;
      }
      handleGlobalRefresh();
    }, intervalMs);

    return () => window.clearInterval(timer);
  }, [
    handleGlobalRefresh,
    preferences.autoRefreshEnabled,
    preferences.refreshIntervalSeconds,
  ]);

  const handleNavigateToAlertsForAgent = (agentName: string) => {
    setAlertsAgentPreset(agentName);
    setActiveTab('alerts');
  };

  const handleNavigateToEndpoint = (agentId: string) => {
    setEndpointIdPreset(agentId);
    setActiveTab('endpoints');
  };

  const handleOpenInvestigation = (investigationId: string) => {
    setInvestigationIdPreset(investigationId);
    setActiveTab('investigations');
  };

  const isDemoMode = getActiveDataProviderMode() === 'demo';

  const connection: ConnectionStatus =
    data?.connection ??
    (isDemoMode
      ? {
          connected: true,
          state: 'demo',
          label: 'Demo Mode',
          detail:
            'Initializing local 30-day NEXUS SOC demonstration dataset...',
          lastChecked: null,
        }
      : {
          connected: false,
          label: 'Wazuh: Connecting',
          detail:
            'Connecting to NEXUS SOC backend for Wazuh Manager telemetry...',
          lastChecked: null,
        });

  const indexerConnection: ConnectionStatus =
    data?.indexerConnection ??
    (isDemoMode
      ? {
          connected: true,
          state: 'demo',
          label: 'Dataset: Local (30d)',
          detail:
            'Initializing local deterministic Wazuh-schema alert dataset...',
          lastChecked: null,
        }
      : {
          connected: false,
          label: 'Indexer: Connecting',
          detail:
            'Connecting to NEXUS SOC backend for Wazuh Indexer telemetry...',
          lastChecked: null,
        });

  return (
    <div className="flex min-h-screen bg-[#080c0a] text-[#eef2f0]">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        connection={connection}
        indexerConnection={indexerConnection}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Header
          activeTab={activeTab}
          timeRange={timeRange}
          onChangeTimeRange={setTimeRange}
          connection={connection}
          indexerConnection={indexerConnection}
          isRefreshing={isRefreshing}
          onRefresh={handleGlobalRefresh}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="flex-1 px-4 py-4 sm:px-6 lg:px-7 lg:py-5">
          <div className="mx-auto max-w-[1560px]">
            {activeTab === 'overview' ? (
              data ? (
                <OverviewView
                  snapshot={data}
                  timeRange={timeRange}
                  isLoading={isRefreshing}
                  onNavigateToAlerts={() => setActiveTab('alerts')}
                  onOpenInvestigation={handleOpenInvestigation}
                />
              ) : (
                <div className="flex h-64 items-center justify-center text-[13px] text-[#7f8e88]">
                  Initializing NEXUS SOC workspace...
                </div>
              )
            ) : activeTab === 'alerts' ? (
              <AlertsView
                timeRange={timeRange}
                refreshSignal={refreshSignal}
                initialAgentFilter={alertsAgentPreset}
                onConsumeInitialAgentFilter={() => setAlertsAgentPreset(null)}
                onOpenInvestigation={handleOpenInvestigation}
              />
            ) : activeTab === 'endpoints' ? (
              <EndpointsView
                timeRange={timeRange}
                refreshSignal={refreshSignal}
                initialEndpointId={endpointIdPreset}
                onConsumeInitialEndpointId={() => setEndpointIdPreset(null)}
                onNavigateToAlertsForAgent={handleNavigateToAlertsForAgent}
              />
            ) : activeTab === 'network' ? (
              <NetworkView
                timeRange={timeRange}
                refreshSignal={refreshSignal}
                onInspectEndpoint={handleNavigateToEndpoint}
                onNavigateToAlertsForAgent={handleNavigateToAlertsForAgent}
              />
            ) : activeTab === 'investigations' ? (
              <InvestigationsView
                timeRange={timeRange}
                initialInvestigationId={investigationIdPreset}
                onConsumeInitialInvestigationId={() =>
                  setInvestigationIdPreset(null)
                }
                onNavigateToAlertsForAgent={handleNavigateToAlertsForAgent}
              />
            ) : (
              <SettingsView
                refreshSignal={refreshSignal}
                onApplyDefaultTimeRange={setTimeRange}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
};

export const App: React.FC = () => (
  <PreferencesProvider>
    <AppShell />
  </PreferencesProvider>
);

export default App;
