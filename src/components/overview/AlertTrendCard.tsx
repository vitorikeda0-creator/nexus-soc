import React, { useMemo, useState } from 'react';
import { TrendingUp } from 'lucide-react';
import { useMonitoringPreferences } from '../../context/PreferencesContext';
import type {
  AlertTrendPoint,
  ConnectionStatus,
  TimeRangeOption,
} from '../../types/soc';
import { getConnectionPresentation } from '../../utils/connectionStatus';
import {
  formatTrendBucketLabel,
  getTimezoneShortLabel,
} from '../../utils/timestampFormatter';

interface AlertTrendCardProps {
  points: AlertTrendPoint[];
  indexerConnection: ConnectionStatus;
  totalAlerts?: number | null;
  timeRange?: TimeRangeOption;
  isLoading?: boolean;
}

const CHART_WIDTH = 640;
const CHART_HEIGHT = 148;
const PAD_LEFT = 42;
const PAD_RIGHT = 14;
const PAD_TOP = 14;
const PAD_BOTTOM = 24;

const DEFAULT_Y_TICKS = [20, 15, 10, 5, 0];

const TIME_RANGE_LABELS: Record<TimeRangeOption, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

function buildLinearPath(coords: { x: number; y: number }[]): string {
  if (coords.length === 0) return '';
  if (coords.length === 1) return `M ${coords[0].x} ${coords[0].y}`;

  return coords
    .map((pt, index) => `${index === 0 ? 'M' : 'L'} ${pt.x} ${pt.y}`)
    .join(' ');
}

function getDisconnectedOverlayText(
  indexerConnection: ConnectionStatus,
  isLoading: boolean,
): string {
  if (isLoading) {
    return 'Loading alert histogram from Wazuh Indexer...';
  }
  switch (indexerConnection.state) {
    case 'auth_error':
      return 'Wazuh Indexer authentication failed — verify credentials';
    case 'tls_error':
      return 'Wazuh Indexer TLS certificate verification failed';
    case 'unconfigured':
      return 'Wazuh Indexer unconfigured — set WAZUH_INDEXER_* in .env';
    case 'invalid_response':
      return 'Unexpected response format from Wazuh Indexer';
    default:
      return 'No telemetry data — Wazuh Indexer unreachable';
  }
}

export const AlertTrendCard: React.FC<AlertTrendCardProps> = ({
  points,
  indexerConnection,
  totalAlerts = null,
  timeRange,
  isLoading = false,
}) => {
  const { preferences } = useMonitoringPreferences();
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const tzLabel = getTimezoneShortLabel(preferences.timezoneMode);
  const plotWidth = CHART_WIDTH - PAD_LEFT - PAD_RIGHT;
  const plotHeight = CHART_HEIGHT - PAD_TOP - PAD_BOTTOM;

  const hasData =
    indexerConnection.connected &&
    points.length > 0 &&
    points.some((point) => point.count !== null && point.count >= 0);

  const hasPositiveCounts =
    hasData && points.some((point) => (point.count ?? 0) > 0);

  const maxY = useMemo(() => {
    if (!hasData) return 20;
    const peak = Math.max(
      4,
      ...points.map((p) => (p.count !== null ? p.count : 0)),
    );
    return Math.ceil(peak / 4) * 4;
  }, [hasData, points]);

  const yLabels = useMemo(() => {
    if (!hasData) return DEFAULT_Y_TICKS;
    const step = maxY / 4;
    return [maxY, step * 3, step * 2, step, 0];
  }, [hasData, maxY]);

  const mappedCoordinates = useMemo(() => {
    if (!hasData || points.length === 0) return [];
    const divisor = Math.max(1, points.length - 1);
    return points.map((pt, index) => {
      const value = pt.count ?? 0;
      const x = PAD_LEFT + (index / divisor) * plotWidth;
      const y = PAD_TOP + plotHeight - (value / maxY) * plotHeight;
      return {
        x,
        y,
        value,
        label: formatTrendBucketLabel(pt.hour, preferences.timezoneMode),
      };
    });
  }, [
    hasData,
    maxY,
    plotHeight,
    plotWidth,
    points,
    preferences.timezoneMode,
  ]);

  const linePath = useMemo(
    () => buildLinearPath(mappedCoordinates),
    [mappedCoordinates],
  );

  const areaPath = useMemo(() => {
    if (mappedCoordinates.length === 0) return '';
    const first = mappedCoordinates[0];
    const last = mappedCoordinates[mappedCoordinates.length - 1];
    const baseY = PAD_TOP + plotHeight;
    return `${linePath} L ${last.x} ${baseY} L ${first.x} ${baseY} Z`;
  }, [linePath, mappedCoordinates, plotHeight]);

  const visibleLabelIndices = useMemo(() => {
    const len = points.length;
    if (len <= 10) {
      return new Set(points.map((_, idx) => idx));
    }
    const stride = Math.ceil(len / 7);
    const indices = new Set<number>();
    for (let i = 0; i < len; i += stride) {
      indices.add(i);
    }
    indices.add(len - 1);
    return indices;
  }, [points]);

  const presentation = getConnectionPresentation(indexerConnection, 'indexer');
  const activePoint =
    hasData &&
      hoveredIndex !== null &&
      hoveredIndex >= 0 &&
      hoveredIndex < mappedCoordinates.length
      ? mappedCoordinates[hoveredIndex]
      : null;

  return (
    <section
      aria-label="Alert Trend"
      className="soc-card flex h-full flex-col justify-between p-4"
    >
      {/* Card Header */}
      <div className="flex flex-wrap items-start justify-between gap-2.5">
        <div className="flex items-start gap-2.5">
          <TrendingUp className="mt-0.5 h-[17px] w-[17px] shrink-0 text-emerald-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[14.5px] font-semibold text-white leading-snug">
                Alert Trend
              </h2>
              {timeRange && (
                <span className="rounded border border-[#22342c] bg-[#101815] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#9eb0a9]">
                  {TIME_RANGE_LABELS[timeRange]}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-[11.5px] text-[#7f8e88]">
              Monitored-agent alerts ({tzLabel} · excludes manager #000)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#a6b4ae]">
          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${hasData ? 'bg-emerald-400' : presentation.dotClass
                }`}
            />
            <span className="tabular-nums font-medium">
              {hasData && totalAlerts !== null
                ? `${totalAlerts.toLocaleString('en-US')} total`
                : 'Total alerts'}
            </span>
          </div>
        </div>
      </div>

      {/* Responsive SVG Chart Container */}
      <div
        className="relative mt-2.5 w-full"
        onMouseLeave={() => setHoveredIndex(null)}
      >
        <svg
          viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
          className="h-auto min-h-[140px] w-full overflow-visible"
          role="img"
          aria-label={
            hasData
              ? 'Alert trend chart over time'
              : 'Alert trend chart awaiting Wazuh Indexer telemetry'
          }
        >
          <defs>
            <linearGradient id="nexusTrendFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {/* Horizontal Gridlines & Y-Axis Labels */}
          {yLabels.map((tick, idx) => {
            const y = PAD_TOP + (idx / (yLabels.length - 1)) * plotHeight;
            return (
              <g key={tick}>
                <line
                  x1={PAD_LEFT}
                  x2={CHART_WIDTH - PAD_RIGHT}
                  y1={y}
                  y2={y}
                  stroke="#1d2924"
                  strokeWidth="1"
                  strokeDasharray={tick === 0 ? undefined : '3 3'}
                />
                <text
                  x={PAD_LEFT - 8}
                  y={y + 3.5}
                  textAnchor="end"
                  className="fill-[#74847e] font-mono text-[10.5px] tabular-nums"
                >
                  {tick.toLocaleString('en-US')}
                </text>
              </g>
            );
          })}

          {/* X-Axis Labels */}
          {points.map((point, index) => {
            if (!visibleLabelIndices.has(index)) {
              return null;
            }
            const divisor = Math.max(1, points.length - 1);
            const x = PAD_LEFT + (index / divisor) * plotWidth;
            const isHovered = hoveredIndex === index;
            const displayHourLabel = formatTrendBucketLabel(
              point.hour,
              preferences.timezoneMode,
            );
            return (
              <text
                key={`${point.hour}-${index}`}
                x={x}
                y={CHART_HEIGHT - 5}
                textAnchor="middle"
                className={`font-mono text-[10.5px] transition-colors ${isHovered ? 'fill-emerald-300 font-semibold' : 'fill-[#74847e]'
                  }`}
              >
                {displayHourLabel}
              </text>
            );
          })}

          {/* Plotted Curve + Interactive Bucket Targets when real telemetry exists */}
          {hasData && mappedCoordinates.length > 0 ? (
            <>
              <path d={areaPath} fill="url(#nexusTrendFill)" />
              <path
                d={linePath}
                fill="none"
                stroke="#22c55e"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />

              {/* Subtle data vertex markers when bucket count is compact */}
              {mappedCoordinates.length <= 12 &&
                mappedCoordinates.map((pt, idx) => (
                  <circle
                    key={`dot-${pt.label}-${idx}`}
                    cx={pt.x}
                    cy={pt.y}
                    r={hoveredIndex === idx ? 4 : 2.3}
                    fill={hoveredIndex === idx ? '#34d399' : '#10b981'}
                    stroke="#090e0c"
                    strokeWidth="1.2"
                    className="pointer-events-none"
                  />
                ))}

              {activePoint && (() => {
                const tooltipW = 134;
                const tooltipH = 24;
                const clampedX = Math.min(
                  CHART_WIDTH - PAD_RIGHT - tooltipW,
                  Math.max(PAD_LEFT, activePoint.x - tooltipW / 2),
                );
                const tooltipY =
                  activePoint.y - tooltipH - 10 >= 2
                    ? activePoint.y - tooltipH - 10
                    : Math.min(PAD_TOP + plotHeight - tooltipH - 4, activePoint.y + 12);
                const countLabel =
                  activePoint.value === 1
                    ? '1 alert'
                    : `${activePoint.value.toLocaleString('en-US')} alerts`;

                return (
                  <g className="pointer-events-none">
                    <line
                      x1={activePoint.x}
                      x2={activePoint.x}
                      y1={PAD_TOP}
                      y2={PAD_TOP + plotHeight}
                      stroke="#34d399"
                      strokeOpacity="0.45"
                      strokeWidth="1"
                      strokeDasharray="3 3"
                    />
                    <circle
                      cx={activePoint.x}
                      cy={activePoint.y}
                      r="4.2"
                      fill="#10b981"
                      stroke="#070b09"
                      strokeWidth="2"
                    />
                    <rect
                      x={clampedX}
                      y={tooltipY}
                      width={tooltipW}
                      height={tooltipH}
                      rx="5"
                      fill="#0c1511"
                      stroke="#255d42"
                      strokeWidth="1"
                    />
                    <text
                      x={clampedX + tooltipW / 2}
                      y={tooltipY + 15.5}
                      textAnchor="middle"
                      className="fill-[#e6f2ec] font-mono text-[10px] font-medium tabular-nums"
                    >
                      {`${activePoint.label} · ${countLabel}`}
                    </text>
                  </g>
                );
              })()}

              {mappedCoordinates.map((pt, idx) => {
                const sliceWidth = Math.max(
                  14,
                  plotWidth / Math.max(1, mappedCoordinates.length),
                );
                return (
                  <rect
                    key={`hit-${pt.label}-${idx}`}
                    x={Math.max(PAD_LEFT - 6, pt.x - sliceWidth / 2)}
                    y={PAD_TOP}
                    width={sliceWidth}
                    height={plotHeight}
                    fill="transparent"
                    tabIndex={0}
                    role="button"
                    aria-label={`${pt.label}: ${pt.value.toLocaleString('en-US')} alerts`}
                    className="cursor-crosshair outline-none"
                    onMouseEnter={() => setHoveredIndex(idx)}
                    onFocus={() => setHoveredIndex(idx)}
                    onBlur={() => setHoveredIndex(null)}
                  >
                    <title>{`${pt.label}: ${pt.value.toLocaleString('en-US')} alerts`}</title>
                  </rect>
                );
              })}
            </>
          ) : (
            <line
              x1={PAD_LEFT}
              x2={CHART_WIDTH - PAD_RIGHT}
              y1={PAD_TOP + plotHeight}
              y2={PAD_TOP + plotHeight}
              stroke="#263730"
              strokeWidth="1.5"
            />
          )}
        </svg>

        {/* Zero Alerts Indicator when connected but 0 events in range */}
        {hasData && !hasPositiveCounts && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center pb-5 pl-6 pr-2">
            <span className="inline-flex items-center gap-2 rounded-full border border-[#22312a] bg-[#0c1210]/90 px-3 py-1.5 text-center text-[11px] sm:px-3.5 sm:text-[11.5px] font-medium text-[#9aa8a2]">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
              <span>0 alerts recorded in selected time range</span>
            </span>
          </div>
        )}

        {/* Disconnected / Error / Loading Indicator */}
        {!hasData && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center pb-5 pl-6 pr-2">
            <span
              title={indexerConnection.detail}
              className="inline-flex items-center gap-2 rounded-full border border-[#22312a] bg-[#0c1210]/90 px-3 py-1.5 text-center text-[11px] sm:px-3.5 sm:text-[11.5px] font-medium text-[#9aa8a2]"
            >
              <span
                className={`h-1.5 w-1.5 shrink-0 rounded-full ${presentation.dotClass}`}
              />
              <span>
                {getDisconnectedOverlayText(indexerConnection, isLoading)}
              </span>
            </span>
          </div>
        )}
      </div>
    </section>
  );
};
