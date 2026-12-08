import React, { useEffect, useRef, useState } from 'react';
import { AlertInspectionDrawer } from '../components/alerts/AlertInspectionDrawer';
import { AlertTrendCard } from '../components/overview/AlertTrendCard';
import { EndpointStatusCard } from '../components/overview/EndpointStatusCard';
import { InfrastructureStatusCard } from '../components/overview/InfrastructureStatusCard';
import { NetworkOverviewCard } from '../components/overview/NetworkOverviewCard';
import { RecentAlertsTable } from '../components/overview/RecentAlertsTable';
import { SeverityCards } from '../components/overview/SeverityCards';
import { fetchInvestigationEvidence } from '../services/socService';
import type {
  RecentAlertItem,
  SecurityAlertRecord,
  SocOverviewSnapshot,
  TimeRangeOption,
} from '../types/soc';

interface OverviewViewProps {
  snapshot: SocOverviewSnapshot;
  timeRange?: TimeRangeOption;
  isLoading?: boolean;
  onNavigateToAlerts: () => void;
  onOpenInvestigation?: (investigationId: string) => void;
}

function toFallbackSecurityAlertRecord(item: RecentAlertItem): SecurityAlertRecord {
  return {
    id: item.id,
    timestamp: item.timestamp,
    rawTimestamp: null,
    severity: item.severity,
    ruleLevel: item.ruleLevel ?? 0,
    ruleId: item.eventId,
    description: item.description,
    agentName: item.agent,
    agentId: item.agentId ?? null,
    agentIp: null,
    windowsEventId: null,
    mitre: null,
    metadata: {
      decoderName: null,
      location: null,
      managerName: null,
      ruleGroups: [],
      ruleFiredTimes: null,
      windowsChannel: null,
      windowsProvider: null,
      windowsComputer: null,
      windowsSeverity: null,
      subjectUser: null,
      targetUser: null,
      logonType: null,
      processName: null,
      sourceIp: null,
      destinationIp: null,
      syscheckPath: null,
      syscheckEvent: null,
      complianceStandards: [],
    },
  };
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  snapshot,
  timeRange,
  isLoading = false,
  onNavigateToAlerts,
  onOpenInvestigation,
}) => {
  const [selectedAlert, setSelectedAlert] =
    useState<SecurityAlertRecord | null>(null);
  const inspectControllerRef = useRef<AbortController | null>(null);
  const inspectRequestIdRef = useRef(0);

  useEffect(() => {
    return () => {
      inspectControllerRef.current?.abort();
    };
  }, []);

  const handleInspectRecentAlert = (item: RecentAlertItem) => {
    inspectControllerRef.current?.abort();
    const controller = new AbortController();
    inspectControllerRef.current = controller;
    const reqId = ++inspectRequestIdRef.current;

    const fallbackRecord = toFallbackSecurityAlertRecord(item);
    setSelectedAlert(fallbackRecord);

    void fetchInvestigationEvidence([item.id], controller.signal)
      .then((res) => {
        if (reqId !== inspectRequestIdRef.current || controller.signal.aborted) {
          return;
        }
        const matched = res.evidence.find(
          (ev) => ev.id === item.id || ev.documentId === item.id,
        );
        if (matched) {
          setSelectedAlert(matched);
        }
      })
      .catch(() => {
        // Keep immediate fallback summary open if evidence fetch is aborted or unavailable
      });
  };

  const handleCloseDrawer = () => {
    inspectControllerRef.current?.abort();
    inspectRequestIdRef.current += 1;
    setSelectedAlert(null);
  };

  return (
    <div className="space-y-3">
      {/* Row 1: Four Severity Summary Cards (Wazuh Indexer) */}
      <SeverityCards
        summary={snapshot.severitySummary}
        indexerConnection={snapshot.indexerConnection}
        isLoading={isLoading}
      />

      {/* Row 2: Alert Trend (Left · Indexer) + Endpoint Status (Right · Manager) */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        <div className="lg:col-span-7">
          <AlertTrendCard
            points={snapshot.alertTrend}
            indexerConnection={snapshot.indexerConnection}
            totalAlerts={snapshot.totalAlerts}
            timeRange={timeRange}
            isLoading={isLoading}
          />
        </div>
        <div className="lg:col-span-5">
          <EndpointStatusCard
            summary={snapshot.endpointSummary}
            connected={snapshot.connection.connected}
            isDemoMode={snapshot.connection.state === 'demo'}
          />
        </div>
      </div>

      {/* Row 3: Infrastructure Status (Left · Manager) + Network Overview (Right · Static VLSM) */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <InfrastructureStatusCard
            nodes={snapshot.infrastructureNodes}
            isDemoMode={snapshot.connection.state === 'demo'}
          />
        </div>
        <div className="lg:col-span-6">
          <NetworkOverviewCard vlans={snapshot.plannedVlans} />
        </div>
      </div>

      {/* Row 4: Recent Alerts Table (Wazuh Indexer) */}
      <RecentAlertsTable
        alerts={snapshot.recentAlerts}
        indexerConnection={snapshot.indexerConnection}
        isLoading={isLoading}
        onViewAll={onNavigateToAlerts}
        onInspectAlert={handleInspectRecentAlert}
      />

      {/* Alert Inspection Drawer */}
      <AlertInspectionDrawer
        alert={selectedAlert}
        onClose={handleCloseDrawer}
        onOpenInvestigation={onOpenInvestigation}
      />
    </div>
  );
};
