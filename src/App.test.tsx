import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from './App';
import type { TunnelApi } from './api';
import type { AppSettings, DiscordInstallation, TunnelState } from './types';

function makeMockApi(overrides: Partial<TunnelApi> = {}): TunnelApi {
  const defaultSettings: AppSettings = {
    mode: 'quick',
    transport: 'proxy',
    country: 'AUTO',
    autoRestartDiscord: true,
    wireguardConfRaw: null,
    wireguardLabel: null,
  };
  const installs: DiscordInstallation[] = [
    {
      channel: 'Discord',
      exeName: 'Discord.exe',
      exePath: 'C:\\Users\\Test\\AppData\\Local\\Discord\\app-1.0.9270\\Discord.exe',
      running: true,
    },
  ];
  return {
    getState: vi.fn(async (): Promise<TunnelState> => ({ status: 'disconnected' })),
    getSettings: vi.fn(async () => defaultSettings),
    saveSettings: vi.fn(async (s) => s),
    importWireguardConf: vi.fn(async (raw: string, label: string): Promise<AppSettings> => ({
      ...defaultSettings,
      mode: 'wireGuard',
      wireguardConfRaw: raw,
      wireguardLabel: label,
    })),
    importWireguardFile: vi.fn(async (): Promise<AppSettings> => ({
      ...defaultSettings,
      mode: 'wireGuard',
      wireguardConfRaw: '[Interface]',
      wireguardLabel: 'us-free.conf',
    })),
    pickWireguardFile: vi.fn(async () => null),
    connect: vi.fn(async () => ({
      status: 'connected' as const,
      exitIp: '186.22.54.113',
      country: 'AR',
      serverName: 'vpn295622396',
      latencyMs: 38,
      mode: 'quick' as const,
      transport: 'proxy' as const,
      proxyPort: 10808,
    })),
    disconnect: vi.fn(async () => ({ status: 'disconnected' as const })),
    switchCountry: vi.fn(async () => ({ status: 'disconnected' as const })),
    detectDiscord: vi.fn(async () => installs),
    restartDiscordNow: vi.fn(async () => {}),
    onStateChanged: vi.fn(async () => () => {}),
    ...overrides,
  };
}

describe('Discord Tunnel App', () => {
  it('renders disconnected state, connects in Quick mode, and shows foreign exit IP', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByText(/Discord \(rodando\)/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Conectado/i)).toBeInTheDocument();
      expect(screen.getByText(/186\.22\.54\.113/)).toBeInTheDocument();
      expect(screen.getByText(/38 ms/)).toBeInTheDocument();
    });
    expect(api.connect).toHaveBeenCalledWith(false);
  });

  it('opens WireGuard import modal with Proton Free guide when no .conf is loaded', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: /WireGuard/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('tab', { name: /WireGuard/i }));
    fireEvent.click(screen.getByRole('button', { name: /Importar \.conf/i }));

    await waitFor(() => {
      expect(screen.getByText(/Proton VPN Free/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Escolher arquivo \.conf/i })).toBeInTheDocument();
    });
  });

  it('displays actionable error message and retry server button when connection fails', async () => {
    const api = makeMockApi({
      connect: vi.fn(async () => {
        throw 'O servidor retornou um IP do Brasil (BR). Tente trocar de servidor.';
      }),
    });
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^conectar$/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));

    await waitFor(() => {
      expect(screen.getByText(/retornou um IP do Brasil/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Trocar servidor/i })).toBeInTheDocument();
    });
  });
});
