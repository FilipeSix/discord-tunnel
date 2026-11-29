import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
    hasWireguardConf: false,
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
      ip: '198.51.100.10',
      countryShort: 'AR',
      countryLong: 'Argentina',
      speedMbps: 111,
      pingMs: 35,
      protocol: 'UDP',
    },
    {
      hostname: 'us-stable',
      ip: '203.0.113.10',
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
    importWireguardConf: vi.fn(async (_raw: string, label: string): Promise<AppSettings> => ({
      ...defaultSettings,
      mode: 'wireGuard',
      hasWireguardConf: true,
      wireguardLabel: label,
    })),
    pickAndImportWireguardFile: vi.fn(async (): Promise<AppSettings | null> => ({
      ...defaultSettings,
      mode: 'wireGuard',
      hasWireguardConf: true,
      wireguardLabel: 'us-free.conf',
    })),
    connect: vi.fn(async () => ({
      status: 'connected' as const,
      exitIp: '198.51.100.10',
      country: 'AR',
      serverName: 'ar-fast',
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
    pickDiscordExecutable: vi.fn(async () => null),
    onStateChanged: vi.fn(async () => () => {}),
    onWarning: vi.fn(async () => () => {}),
    getHealth: vi.fn(async () => ({ status: 'healthy' as const, message: 'Túnel verificado.', checkedAt: null, consecutiveFailures: 0 })),
    selectWireguardProfile: vi.fn(async () => defaultSettings),
    testWireguardProfile: vi.fn(async (id) => ({ profileId: id, latencyMs: 50, country: 'US', error: null })),
    cancelProfileTest: vi.fn(async () => {}),
    ...overrides,
  };
}

describe('Discord Tunnel App', () => {
  it('lets the user explicitly import a session-only profile', async () => {
    const api = makeMockApi();
    render(<App api={api} />);
    await screen.findByRole('button', { name: /Perfis WireGuard/i });
    fireEvent.click(screen.getByRole('button', { name: /Perfis WireGuard/i }));
    fireEvent.click(screen.getByRole('checkbox', { name: /Usar somente nesta sessão/i }));
    fireEvent.click(screen.getByRole('button', { name: /Escolher arquivo .conf/i }));
    await waitFor(() => expect(api.pickAndImportWireguardFile).toHaveBeenCalledWith(true));
  });

  it('chooses a native Discord executable through the backend picker', async () => {
    const api = makeMockApi();
    render(<App api={api} />);
    const choose = await screen.findByRole('button', { name: /Escolher executável/i });
    fireEvent.click(choose);
    await waitFor(() => expect(api.pickDiscordExecutable).toHaveBeenCalledWith(false));
  });
  it('uses Linux session labels and disables the unavailable TUN transport', async () => {
    const api = makeMockApi();
    const defaults = await api.getSettings();
    api.getSettings = vi.fn(async () => ({ ...defaults, platform: 'linux' as const, tunAvailable: false, tunUnavailableReason: 'Para usar TUN Completo, instale o pacote .deb, .rpm ou AUR.' }));
    render(<App api={api} />);
    await screen.findByText(/Para usar TUN Completo, instale/);
    expect(screen.getByRole('option', { name: /TUN.*indisponível no Linux/ })).toBeDisabled();
    fireEvent.click(screen.getByText('Preferências'));
    const startup = screen.getByRole('checkbox', { name: /Iniciar com a sessão/ });
    fireEvent.click(startup);
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith(expect.objectContaining({ startWithWindows: true, transport: 'proxy' })));
  });
  it('enables TUN when the Linux backend reports an installed helper', async () => {
    const api = makeMockApi();
    const defaults = await api.getSettings();
    api.getSettings = vi.fn(async () => ({ ...defaults, platform: 'linux' as const, tunAvailable: true }));
    render(<App api={api} />);
    await screen.findByText(/Linux: TUN disponível/);
    expect(screen.getByRole('option', { name: /TUN.*TCP/ })).toBeEnabled();
  });
  const connected: TunnelState = { status: 'connected', exitIp: '198.51.100.10', country: 'AR', serverName: 'ar-fast', latencyMs: 38, mode: 'quick', transport: 'proxy', proxyPort: 10808 };

  it('supports Escape and restores keyboard focus after closing a modal', async () => {
    const api = makeMockApi();
    render(<App api={api} />);
    await screen.findByText(/Discord \(rodando\)/i);
    const trigger = screen.getByRole('button', { name: /Importar \.conf/i });
    trigger.focus();
    fireEvent.click(trigger);
    expect(screen.getByRole('button', { name: /^fechar$/i })).toHaveFocus();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it('serializes rapid preference changes without reverting the newer selection', async () => {
    let firstSaved!: (settings: AppSettings) => void;
    const calls: AppSettings[] = [];
    const api = makeMockApi({ saveSettings: vi.fn((settings) => {
      calls.push(settings);
      return calls.length === 1 ? new Promise<AppSettings>((resolve) => { firstSaved = resolve; }) : Promise.resolve(settings);
    }) });
    render(<App api={api} />);
    await screen.findByText(/Discord \(rodando\)/i);
    fireEvent.change(screen.getByLabelText(/Transporte/i), { target: { value: 'tun' } });
    fireEvent.click(screen.getByRole('tab', { name: /WireGuard/i }));
    await waitFor(() => expect(calls).toHaveLength(1));
    await act(async () => { firstSaved(calls[0]); });
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1]).toMatchObject({ mode: 'wireGuard', transport: 'tun' });
    expect(screen.getByLabelText(/Transporte/i)).toHaveValue('tun');
    expect(screen.getByRole('tab', { name: /WireGuard/i })).toHaveAttribute('aria-selected', 'true');
  });

  it('keeps a connected tunnel controllable when saving a preference fails', async () => {
    const api = makeMockApi({ getState: vi.fn(async () => connected), saveSettings: vi.fn(async () => { throw new Error('Disco indisponível'); }) });
    render(<App api={api} />);
    await screen.findByRole('button', { name: /^desconectar$/i });
    fireEvent.click(screen.getByText('Preferências'));
    fireEvent.click(screen.getByLabelText(/Reconectar automaticamente/i));
    await screen.findByText(/Não foi possível salvar a preferência/i);
    expect(screen.getByRole('button', { name: /^desconectar$/i })).toBeEnabled();
    expect(screen.getByLabelText(/Reconectar automaticamente/i)).toBeChecked();
  });

  it('keeps tunnel status connected when restarting Discord fails', async () => {
    const api = makeMockApi({ getState: vi.fn(async () => connected), restartDiscordNow: vi.fn(async () => { throw new Error('Permissão negada'); }) });
    render(<App api={api} />);
    await screen.findByRole('button', { name: /^desconectar$/i });
    fireEvent.click(screen.getByTitle('Reiniciar Discord(s) agora'));
    await screen.findByText(/Não foi possível reiniciar o Discord/i);
    expect(screen.getByRole('button', { name: /^desconectar$/i })).toBeEnabled();
  });

  it('ignores a late connect response after the user cancels', async () => {
    let finish!: (state: TunnelState) => void;
    const api = makeMockApi({ connect: vi.fn(() => new Promise<TunnelState>((resolve) => { finish = resolve; })) });
    render(<App api={api} />);
    await screen.findByText(/Discord \(rodando\)/i);
    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Cancelar conexão/i }));
    await waitFor(() => expect(api.disconnect).toHaveBeenCalled());
    await act(async () => { finish(connected); });
    expect(screen.getByText('Desconectado')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^desconectar$/i })).not.toBeInTheDocument();
  });

  it('warns when the selected country differs from the verified exit country', async () => {
    const api = makeMockApi({ getState: vi.fn(async () => connected) });
    const settings = await api.getSettings();
    api.getSettings = vi.fn(async () => ({ ...settings, country: 'US' }));
    render(<App api={api} />);
    expect(await screen.findByText(/país solicitado \(US\)/i)).toBeInTheDocument();
  });

  it('keeps invalid pasted profile text for correction', async () => {
    const api = makeMockApi({ importWireguardConf: vi.fn(async () => { throw new Error('Endpoint ausente'); }) });
    render(<App api={api} />);
    await screen.findByText(/Discord \(rodando\)/i);
    fireEvent.click(screen.getByRole('button', { name: /Importar \.conf/i }));
    const input = screen.getByPlaceholderText(/PrivateKey/i);
    fireEvent.change(input, { target: { value: '[Interface]\nPrivateKey = invalid' } });
    fireEvent.click(screen.getByRole('button', { name: /Salvar configuração/i }));
    await screen.findByText(/Endpoint ausente/);
    expect(input).toHaveValue('[Interface]\nPrivateKey = invalid');
  });

  it('tests saved profiles independently and selects the lowest measured latency', async () => {
    const api = makeMockApi({
      testWireguardProfile: vi.fn(async (id) => ({ profileId: id, latencyMs: id === 'a' ? 90 : 40, country: 'US', error: null })),
    });
    const settings = { ...await api.getSettings(), wireguardProfiles: [{ id: 'a', label: 'US A' }, { id: 'b', label: 'US B' }], selectedWireguardProfileId: 'a' };
    api.getSettings = vi.fn(async () => settings);
    render(<App api={api} />);
    await screen.findByText(/Discord \(rodando\)/i);
    fireEvent.click(screen.getByRole('button', { name: /Importar \.conf/i }));
    fireEvent.click(screen.getAllByRole('button', { name: /^testar$/i })[0]);
    await screen.findByText('90 ms HTTPS · US');
    fireEvent.click(screen.getAllByRole('button', { name: /^testar$/i })[1]);
    await screen.findByText('40 ms HTTPS · US');
    fireEvent.click(screen.getByRole('button', { name: /Usar melhor resultado/i }));
    await waitFor(() => expect(api.selectWireguardProfile).toHaveBeenCalledWith('b', false));
    expect(api.connect).not.toHaveBeenCalled();
  });
  it('renders disconnected state, connects in Quick mode, and shows foreign exit IP', async () => {
    const api = makeMockApi();
    render(<App api={api} />);

    await waitFor(() => {
      expect(screen.getByText(/Discord \(rodando\)/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^conectar$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Conectado/i)).toBeInTheDocument();
      expect(screen.getByText(/198\.51\.100\.10/)).toBeInTheDocument();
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
      '[Interface]\nPrivateKey = k=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = 198.51.100.4:51820';
    fireEvent.change(screen.getByPlaceholderText(/PrivateKey/i), {
      target: { value: confText },
    });
    fireEvent.click(screen.getByRole('button', { name: /Salvar configuração/i }));

    await waitFor(() => {
      expect(api.importWireguardConf).toHaveBeenCalledWith(confText, 'proton-wireguard.conf', false);
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
  });

  it('disconnects cleanly and switches country when connected', async () => {
    const api = makeMockApi({
      switchCountry: vi.fn(async (country) => ({
        status: 'connected' as const,
        exitIp: '203.0.113.10',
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
      expect(screen.getByText(/203\.0\.113\.10/)).toBeInTheDocument();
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

    fireEvent.click(screen.getByText('Preferências'));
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
