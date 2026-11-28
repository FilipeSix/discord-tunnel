import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from './App';
import type { TunnelApi } from './api';
import type {
  AppSettings,
  DiscordInstallation,
  QuickServerSummary,
  TunnelState,
} from './types';

function makeMockApi(overrides: Partial<TunnelApi> = {}): TunnelApi {
  const defaultSettings: AppSettings = {
    mode: 'quick',
    transport: 'proxy',
    country: 'AUTO',
    autoRestartDiscord: true,
    wireguardConfRaw: null,
    wireguardLabel: null,
    autoReconnect: true,
    startWithWindows: false,
    autoConnectOnStart: false,
  };
  const installs: DiscordInstallation[] = [
    {
      channel: 'Discord',
      exeName: 'Discord.exe',
      exePath: 'C:\\Users\\Test\\AppData\\Local\\Discord\\app-1.0.9270\\Discord.exe',
      running: true,
    },
  ];
  const sampleServers: QuickServerSummary[] = [
    {
      hostname: 'ar-fast',
      ip: '186.22.54.113',
      countryShort: 'AR',
      countryLong: 'Argentina',
      speedMbps: 111,
      pingMs: 35,
      protocol: 'UDP',
    },
    {
      hostname: 'us-stable',
      ip: '198.51.100.10',
      countryShort: 'US',
      countryLong: 'United States',
      speedMbps: 85,
      pingMs: 110,
      protocol: 'TCP',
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
    listQuickServers: vi.fn(async () => sampleServers),
    getLogs: vi.fn(async () => ['INFO sing-box started', 'INFO tunnel established']),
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
    expect(api.connect).toHaveBeenCalledWith(false, undefined);
  });

  it('shows multiple running Discord channels together', async () => {
    const api = makeMockApi({
      detectDiscord: vi.fn(async () => [
        { channel: 'Discord', exeName: 'Discord.exe', exePath: 'C:\\a', running: true },
        { channel: 'Discord PTB', exeName: 'DiscordPTB.exe', exePath: 'C:\\b', running: true },
      ]),
    });
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByText(/Discord \+ Discord PTB \(rodando\)/i)).toBeInTheDocument();
    });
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

  it('displays actionable error message and retry button when connection fails', async () => {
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
      expect(screen.getByRole('button', { name: /Trocar/i })).toBeInTheDocument();
    });
  });

  it('opens WireGuard modal when clicking CONECTAR without imported .conf and supports paste import', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: /WireGuard/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('tab', { name: /WireGuard/i }));
    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));

    await waitFor(() => {
      expect(screen.getByRole('dialog', { name: /Importar WireGuard/i })).toBeInTheDocument();
    });
    expect(api.connect).not.toHaveBeenCalled();

    const confText =
      '[Interface]\nPrivateKey = k=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = 1.2.3.4:51820';
    fireEvent.change(screen.getByPlaceholderText(/PrivateKey/i), {
      target: { value: confText },
    });
    fireEvent.click(screen.getByRole('button', { name: /Salvar configuração/i }));

    await waitFor(() => {
      expect(api.importWireguardConf).toHaveBeenCalledWith(confText, 'proton-wireguard.conf');
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
  });

  it('disconnects cleanly and switches country when connected', async () => {
    const api = makeMockApi({
      switchCountry: vi.fn(async (country) => ({
        status: 'connected' as const,
        exitIp: '198.51.100.10',
        country,
        serverName: 'us-node',
        latencyMs: 95,
        mode: 'quick' as const,
        transport: 'proxy' as const,
        proxyPort: 10808,
      })),
    });
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^conectar$/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^desconectar$/i })).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/País/i), { target: { value: 'US' } });
    await waitFor(() => {
      expect(api.switchCountry).toHaveBeenCalledWith('US');
      expect(screen.getByText(/198\.51\.100\.10/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^desconectar$/i }));
    await waitFor(() => {
      expect(api.disconnect).toHaveBeenCalled();
      expect(screen.getByText(/Desconectado/i)).toBeInTheDocument();
    });
  });

  it('persists transport change to TUN, mode change to WireGuard, and autostart toggle', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByLabelText(/Transporte/i)).toHaveValue('proxy');
    });

    fireEvent.change(screen.getByLabelText(/Transporte/i), { target: { value: 'tun' } });

    await waitFor(() => {
      expect(api.saveSettings).toHaveBeenCalledWith(
        expect.objectContaining({ transport: 'tun' }),
      );
      expect(screen.getByLabelText(/Transporte/i)).toHaveValue('tun');
    });

    fireEvent.click(screen.getByRole('tab', { name: /WireGuard/i }));

    await waitFor(() => {
      expect(api.saveSettings).toHaveBeenCalledWith(
        expect.objectContaining({ mode: 'wireGuard', transport: 'tun' }),
      );
      expect(screen.getByRole('tab', { name: /WireGuard/i })).toHaveAttribute(
        'aria-selected',
        'true',
      );
    });

    fireEvent.click(screen.getByLabelText(/Iniciar com o Windows/i));

    await waitFor(() => {
      expect(api.saveSettings).toHaveBeenCalledWith(
        expect.objectContaining({ startWithWindows: true }),
      );
    });
  });

  it('opens server list modal and connects directly to chosen server', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Servidores/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Servidores/i }));

    await waitFor(() => {
      expect(screen.getByText('ar-fast')).toBeInTheDocument();
      expect(screen.getByText(/111 Mbps/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('ar-fast'));

    await waitFor(() => {
      expect(api.connect).toHaveBeenCalledWith(false, 'ar-fast');
    });
  });

  it('opens diagnostic logs modal and displays sing-box output', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Logs de diagnóstico/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Logs de diagnóstico/i }));

    await waitFor(() => {
      expect(screen.getByText(/INFO tunnel established/)).toBeInTheDocument();
    });
  });
});
