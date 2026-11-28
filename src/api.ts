import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { open } from '@tauri-apps/plugin-dialog';
import type {
  AppSettings,
  DiscordInstallation,
  QuickServerSummary,
  TunnelState,
} from './types';

export interface TunnelApi {
  getState: () => Promise<TunnelState>;
  getSettings: () => Promise<AppSettings>;
  saveSettings: (settings: AppSettings) => Promise<AppSettings>;
  importWireguardConf: (raw: string, label: string) => Promise<AppSettings>;
  importWireguardFile: (path: string) => Promise<AppSettings>;
  pickWireguardFile: () => Promise<string | null>;
  connect: (rotateServer?: boolean, preferredHostname?: string) => Promise<TunnelState>;
  disconnect: () => Promise<TunnelState>;
  switchCountry: (country: string) => Promise<TunnelState>;
  listQuickServers: (country?: string) => Promise<QuickServerSummary[]>;
  getLogs: () => Promise<string[]>;
  detectDiscord: () => Promise<DiscordInstallation[]>;
  restartDiscordNow: () => Promise<void>;
  onStateChanged: (cb: (state: TunnelState) => void) => Promise<UnlistenFn>;
}

export const tauriApi: TunnelApi = {
  getState: () => invoke<TunnelState>('get_state'),
  getSettings: () => invoke<AppSettings>('get_settings'),
  saveSettings: (settings) => invoke<AppSettings>('save_settings', { settings }),
  importWireguardConf: (raw, label) =>
    invoke<AppSettings>('import_wireguard_conf', { raw, label }),
  importWireguardFile: (path) => invoke<AppSettings>('import_wireguard_file', { path }),
  pickWireguardFile: async () => {
    const selected = await open({
      multiple: false,
      filters: [{ name: 'WireGuard Config', extensions: ['conf'] }],
    });
    return typeof selected === 'string' ? selected : null;
  },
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
};
