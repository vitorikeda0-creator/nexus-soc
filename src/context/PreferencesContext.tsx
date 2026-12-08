import React, { createContext, useCallback, useContext, useState } from 'react';
import type { MonitoringPreferences } from '../types/soc';
import {
  DEFAULT_MONITORING_PREFERENCES,
  loadMonitoringPreferences,
  restoreDefaultMonitoringPreferences,
  saveMonitoringPreferences,
} from '../utils/settingsStorage';

interface PreferencesContextValue {
  preferences: MonitoringPreferences;
  updatePreferences: (patch: Partial<MonitoringPreferences>) => MonitoringPreferences;
  restoreDefaults: () => MonitoringPreferences;
}

const PreferencesContext = createContext<PreferencesContextValue>({
  preferences: DEFAULT_MONITORING_PREFERENCES,
  updatePreferences: () => DEFAULT_MONITORING_PREFERENCES,
  restoreDefaults: () => DEFAULT_MONITORING_PREFERENCES,
});

export const PreferencesProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [preferences, setPreferences] = useState<MonitoringPreferences>(() =>
    loadMonitoringPreferences(),
  );

  const updatePreferences = useCallback(
    (patch: Partial<MonitoringPreferences>) => {
      let nextPrefs = DEFAULT_MONITORING_PREFERENCES;
      setPreferences((prev) => {
        nextPrefs = saveMonitoringPreferences({ ...prev, ...patch });
        return nextPrefs;
      });
      return nextPrefs;
    },
    [],
  );

  const restoreDefaults = useCallback(() => {
    const defaults = restoreDefaultMonitoringPreferences();
    setPreferences(defaults);
    return defaults;
  }, []);

  return (
    <PreferencesContext.Provider
      value={{ preferences, updatePreferences, restoreDefaults }}
    >
      {children}
    </PreferencesContext.Provider>
  );
};

export function useMonitoringPreferences(): PreferencesContextValue {
  return useContext(PreferencesContext);
}
