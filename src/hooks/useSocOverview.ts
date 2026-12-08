import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchSocOverview } from '../services/socService';
import type { SocOverviewSnapshot, TimeRangeOption } from '../types/soc';

export function useSocOverview(initialTimeRange: TimeRangeOption = '24h') {
  const [timeRange, setTimeRange] = useState<TimeRangeOption>(initialTimeRange);
  const [data, setData] = useState<SocOverviewSnapshot | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const requestIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const loadSnapshot = useCallback(async (range: TimeRangeOption) => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const reqId = ++requestIdRef.current;

    setIsRefreshing(true);
    try {
      const snapshot = await fetchSocOverview(range, controller.signal);
      if (reqId !== requestIdRef.current || controller.signal.aborted) {
        return;
      }
      setData(snapshot);
    } catch {
      // Aborted requests are intentionally ignored so newer responses win.
    } finally {
      if (reqId === requestIdRef.current) {
        setIsRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadSnapshot(timeRange);
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [loadSnapshot, timeRange]);

  const refresh = useCallback(() => {
    void loadSnapshot(timeRange);
  }, [loadSnapshot, timeRange]);

  return {
    data,
    timeRange,
    setTimeRange,
    isRefreshing,
    refresh,
  };
}
