/// <reference types="vite/client" />

/** Compile-time constant defined in vite.config.ts; always `false` in production builds. */
declare const __PAYCHECK_MOCKS__: boolean;

interface ImportMetaEnv {
  readonly VITE_USE_MOCKS?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
