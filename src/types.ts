export type TunnelMode = 'quick' | 'wireGuard';
export type TransportMode = 'proxy' | 'tun';

export interface WireGuardProfile { id: string; label: string; sessionOnly?: boolean }
export interface ProbeStats { medianMs: number | null; variationMs: number | null; successfulSamples: number; failedSamples: number }
export interface ProfileTestResult { profileId: string; latencyMs: number | null; country: string | null; error: string | null; quality?: ProbeStats | null }
export interface HealthSnapshot { status: 'idle' | 'healthy' | 'degraded'; message: string; checkedAt: number | null; consecutiveFailures: number }

export interface AppSettings {
  customDiscordPath?: string | null;
  platform?: 'windows' | 'linux';
  tunAvailable?: boolean;
  tunUnavailableReason?: string | null;
  mode: TunnelMode;
  transport: TransportMode;
  country: string;
  autoRestartDiscord: boolean;
  hasWireguardConf: boolean;
  wireguardLabel: string | null;
  autoReconnect: boolean;
  startWithWindows: boolean;
  autoConnectOnStart: boolean;
  wireguardProfiles?: WireGuardProfile[];
  selectedWireguardProfileId?: string | null;
}

export interface QuickServerSummary {
  hostname: string;
  ip: string;
  countryShort: string;
  countryLong: string;
  speedMbps: number;
  pingMs: number;
  protocol: string;
  measuredLatencyMs?: number | null;
  variationMs?: number | null;
  failedSamples?: number;
  successfulSamples?: number;
  successfulConnections?: number;
  coolingDown?: boolean;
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
  kind?: 'native' | 'wrapper' | 'flatpak' | 'snap';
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
