import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AppSettings,
  DiscordInstallation,
  QuickServerSummary,
  TunnelState,
  ProfileTestResult,
  HealthSnapshot,
} from './types';

export interface TunnelApi {
  frontendReady?: () => Promise<void>;
  getState: () => Promise<TunnelState>;
  getSettings: () => Promise<AppSettings>;
  saveSettings: (settings: AppSettings) => Promise<AppSettings>;
  importWireguardConf: (raw: string, label: string) => Promise<AppSettings>;
  pickAndImportWireguardFile: () => Promise<AppSettings | null>;
  connect: (rotateServer?: boolean, preferredHostname?: string) => Promise<TunnelState>;
  disconnect: () => Promise<TunnelState>;
  switchCountry: (country: string) => Promise<TunnelState>;
  listQuickServers: (country?: string) => Promise<QuickServerSummary[]>;
  getLogs: () => Promise<string[]>;
  detectDiscord: () => Promise<DiscordInstallation[]>;
  restartDiscordNow: () => Promise<void>;
  onStateChanged: (cb: (state: TunnelState) => void) => Promise<UnlistenFn>;
  onWarning: (cb: (message: string) => void) => Promise<UnlistenFn>;
  getHealth: () => Promise<HealthSnapshot>;
  selectWireguardProfile: (id: string, remove?: boolean) => Promise<AppSettings>;
  testWireguardProfile: (id: string) => Promise<ProfileTestResult>;
  cancelProfileTest: () => Promise<void>;
}

export const tauriApi: TunnelApi = {
  frontendReady: () => invoke<void>('frontend_ready'),
  getState: () => invoke<TunnelState>('get_state'),
  getSettings: () => invoke<AppSettings>('get_settings'),
  saveSettings: (settings) =>
    invoke<AppSettings>('save_settings', {
      settings: {
        mode: settings.mode,
        transport: settings.transport,
        country: settings.country,
        autoRestartDiscord: settings.autoRestartDiscord,
        autoReconnect: settings.autoReconnect,
        startWithWindows: settings.startWithWindows,
        autoConnectOnStart: settings.autoConnectOnStart,
      },
    }),
  importWireguardConf: (raw, label) =>
    invoke<AppSettings>('import_wireguard_conf', { raw, label }),
  pickAndImportWireguardFile: () =>
    invoke<AppSettings | null>('pick_and_import_wireguard_file'),
  connect: (rotateServer = false, preferredHostname) =>
    invoke<TunnelState>('connect', {
      rotateServer,
      preferredHostname: preferredHostname ?? null,
    }),
  disconnect: () => invoke<TunnelState>('disconnect'),
  switchCountry: (country) => invoke<TunnelState>('switch_country', { country }),
  listQuickServers: (country) =>
    invoke<QuickServerSummary[]>('list_quick_servers', { country: country ?? null }),
  getLogs: () => invoke<string[]>('get_logs'),
  detectDiscord: () => invoke<DiscordInstallation[]>('detect_discord'),
  restartDiscordNow: () => invoke<void>('restart_discord_now'),
  onStateChanged: (cb) =>
    listen<TunnelState>('tunnel-state-changed', (event) => cb(event.payload)),
  onWarning: (cb) => listen<string>('app-warning', (event) => cb(event.payload)),
  getHealth: () => invoke<HealthSnapshot>('get_health'),
  selectWireguardProfile: (id, remove = false) => invoke<AppSettings>('select_wireguard_profile', { id, remove }),
  testWireguardProfile: (id) => invoke<ProfileTestResult>('test_wireguard_profile', { id }),
  cancelProfileTest: () => invoke<void>('cancel_profile_test'),
};
