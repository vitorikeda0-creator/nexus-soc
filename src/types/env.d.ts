interface ImportMetaEnv {
  readonly VITE_SOC_DATA_MODE?: string;
}

interface ImportMeta {
  readonly env?: ImportMetaEnv;
}

declare const __APP_VERSION__: string | undefined;
