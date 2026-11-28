export type TunnelMode = 'quick' | 'wireGuard';
export type TransportMode = 'proxy' | 'tun';

export interface AppSettings {
  mode: TunnelMode;
  transport: TransportMode;
  country: string;
  autoRestartDiscord: boolean;
  wireguardConfRaw: string | null;
  wireguardLabel: string | null;
  autoReconnect: boolean;
  startWithWindows: boolean;
  autoConnectOnStart: boolean;
}

export interface QuickServerSummary {
  hostname: string;
  ip: string;
  countryShort: string;
  countryLong: string;
  speedMbps: number;
  pingMs: number;
  protocol: string;
}

export type TunnelState =
  | { status: 'disconnected' }
  | { status: 'connecting'; step: string }
  | {
      status: 'connected';
      exitIp: string;
      country: string;
      serverName: string;
      latencyMs: number;
      mode: TunnelMode;
      transport: TransportMode;
      proxyPort: number | null;
    }
  | { status: 'error'; message: string };

export interface DiscordInstallation {
  channel: string;
  exeName: string;
  exePath: string;
  running: boolean;
}

export const COUNTRY_OPTIONS = [
  { code: 'AUTO', label: 'Automático (mais rápido)' },
  { code: 'AR', label: 'Argentina (AR)' },
  { code: 'US', label: 'Estados Unidos (US)' },
  { code: 'CA', label: 'Canadá (CA)' },
  { code: 'NL', label: 'Holanda (NL)' },
  { code: 'DE', label: 'Alemanha (DE)' },
  { code: 'JP', label: 'Japão (JP)' },
  { code: 'KR', label: 'Coreia do Sul (KR)' },
] as const;
