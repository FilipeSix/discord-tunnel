import React from 'react';
import { createRoot } from 'react-dom/client';
import App from '/src/App.tsx';
import type { TunnelApi } from '/src/api.ts';
import type { AppSettings, TunnelState } from '/src/types.ts';
const params = new URLSearchParams(location.search);
let settings: AppSettings = { platform: params.get('platform') === 'linux' ? 'linux' : 'windows', tunAvailable: true, mode: 'quick', transport: 'proxy', country: 'AUTO', autoRestartDiscord: true, hasWireguardConf: true, wireguardLabel: 'Netherlands', autoReconnect: true, startWithWindows: false, autoConnectOnStart: false, wireguardProfiles: [{ id: 'nl', label: 'Netherlands' }, { id: 'us', label: 'United States' }], selectedWireguardProfileId: 'nl' };
const connected: TunnelState = { status: 'connected', country: 'NL', exitIp: '198.51.100.42', serverName: 'Netherlands - WireGuard', latencyMs: 42, mode: 'quick', transport: 'proxy', proxyPort: 10808 };
let state: TunnelState = params.get('state') === 'connected' ? connected : params.get('state') === 'connecting' ? { status: 'connecting', step: 'Comparando as melhores rotas at� o Discord...' } : params.get('state') === 'error' ? { status: 'error', message: 'Este servidor n�o respondeu. Escolha outra rota e tente novamente.' } : { status: 'disconnected' };
let changed: ((state: TunnelState) => void) | undefined;
const servers = [
  { hostname: 'Amsterdam 01', ip: '198.51.100.1', countryShort: 'NL', countryLong: 'Netherlands', speedMbps: 120, pingMs: 40, measuredLatencyMs: 42, variationMs: 3, successfulSamples: 3, failedSamples: 0, protocol: 'UDP' },
  { hostname: 'Buenos Aires 02', ip: '198.51.100.2', countryShort: 'AR', countryLong: 'Argentina', speedMbps: 90, pingMs: 50, measuredLatencyMs: 55, variationMs: 5, successfulSamples: 3, failedSamples: 0, protocol: 'UDP' },
  { hostname: 'New York 01', ip: '198.51.100.3', countryShort: 'US', countryLong: 'United States', speedMbps: 150, pingMs: 110, measuredLatencyMs: 115, variationMs: 8, successfulSamples: 3, failedSamples: 0, protocol: 'TCP' },
];
const noop = async () => {};
const api: TunnelApi = {
  frontendReady: noop, getState: async () => state, getSettings: async () => settings,
  saveSettings: async (next) => (settings = { ...settings, ...next }),
  importWireguardConf: async () => settings, pickAndImportWireguardFile: async () => settings,
  connect: async () => { state = { status: 'connecting', step: 'Comparando as melhores rotas at� o Discord...' }; changed?.(state); await new Promise((done) => setTimeout(done, 900)); state = connected; changed?.(state); return state; },
  disconnect: async () => { state = { status: 'disconnected' }; changed?.(state); return state; },
  switchCountry: async () => connected,
  listQuickServers: async () => servers,
  getLogs: async () => ['[Pr�via visual] Dados simulados; nenhum t�nel foi iniciado.', 'Estado de exemplo dispon�vel para conferir o layout.'],
  detectDiscord: async () => [{ channel: 'Discord', exeName: 'Discord.exe', exePath: '/usr/lib/discord/Discord', running: true }],
  restartDiscordNow: noop, pickDiscordExecutable: async () => settings,
  onStateChanged: async (cb) => { changed = cb; return () => { changed = undefined; }; },
  onWarning: async () => () => {},
  getHealth: async () => ({ status: 'healthy', message: 'T�nel verificado: acesso HTTPS e IP fora do Brasil.', checkedAt: 1795975200, consecutiveFailures: 0 }),
  selectWireguardProfile: async (id) => (settings = { ...settings, selectedWireguardProfileId: id, wireguardLabel: settings.wireguardProfiles?.find(p => p.id === id)?.label ?? null }),
  testWireguardProfile: async (id) => ({ profileId: id, latencyMs: 42, country: 'NL', error: null, quality: { medianMs: 42, variationMs: 3, successfulSamples: 3, failedSamples: 0 } }),
  cancelProfileTest: noop,
};
createRoot(document.getElementById('root')!).render(<App api={api} />);
