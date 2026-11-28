import { useEffect, useRef, useState } from 'react';
import { FileKey2, Power, RefreshCw } from 'lucide-react';
import { tauriApi, type TunnelApi } from './api';
import { ModeTabs } from './components/ModeTabs';
import { StatusPanel } from './components/StatusPanel';
import { WireGuardModal } from './components/WireGuardModal';
import type {
  AppSettings,
  DiscordInstallation,
  TransportMode,
  TunnelMode,
  TunnelState,
} from './types';
import './App.css';

const DEFAULT_SETTINGS: AppSettings = {
  mode: 'quick',
  transport: 'proxy',
  country: 'AUTO',
  autoRestartDiscord: true,
  wireguardConfRaw: null,
  wireguardLabel: null,
};

interface AppProps {
  api?: TunnelApi;
}

export default function App({ api = tauriApi }: AppProps) {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const settingsRef = useRef<AppSettings>(DEFAULT_SETTINGS);
  const [tunnelState, setTunnelState] = useState<TunnelState>({ status: 'disconnected' });
  const [installations, setInstallations] = useState<DiscordInstallation[]>([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function applySettings(next: AppSettings) {
    settingsRef.current = next;
    setSettings(next);
  }

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    async function bootstrap() {
      try {
        const [loadedSettings, currentState, detected] = await Promise.all([
          api.getSettings(),
          api.getState(),
          api.detectDiscord(),
        ]);
        if (!active) return;
        applySettings(loadedSettings);
        setTunnelState(currentState);
        setInstallations(detected);
        unlisten = await api.onStateChanged((next) => {
          if (active) setTunnelState(next);
        });
      } catch (err) {
        if (active) {
          setTunnelState({ status: 'error', message: String(err) });
        }
      }
    }

    void bootstrap();
    return () => {
      active = false;
      unlisten?.();
    };
  }, [api]);

  async function updateSettings(patch: Partial<AppSettings>) {
    const next: AppSettings = { ...settingsRef.current, ...patch };
    applySettings(next);
    try {
      const saved = await api.saveSettings(next);
      applySettings(saved);
    } catch (err) {
      setTunnelState({ status: 'error', message: String(err) });
    }
  }

  async function handleConnect(rotateServer = false) {
    if (settings.mode === 'wireGuard' && !settings.wireguardConfRaw) {
      setModalError(null);
      setModalOpen(true);
      return;
    }
    setBusy(true);
    setTunnelState({
      status: 'connecting',
      step: rotateServer
        ? 'Trocando para outro servidor fora do Brasil...'
        : 'Iniciando túnel seguro...',
    });
    try {
      const result = await api.connect(rotateServer);
      setTunnelState(result);
      const detected = await api.detectDiscord();
      setInstallations(detected);
    } catch (err) {
      setTunnelState({ status: 'error', message: String(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleDisconnect() {
    setBusy(true);
    try {
      const result = await api.disconnect();
      setTunnelState(result);
      const detected = await api.detectDiscord();
      setInstallations(detected);
    } catch (err) {
      setTunnelState({ status: 'error', message: String(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleCountryChange(country: string) {
    if (tunnelState.status === 'connected' && settingsRef.current.mode === 'quick') {
      applySettings({ ...settingsRef.current, country });
      setBusy(true);
      try {
        const result = await api.switchCountry(country);
        setTunnelState(result);
      } catch (err) {
        setTunnelState({ status: 'error', message: String(err) });
      } finally {
        setBusy(false);
      }
    } else {
      await updateSettings({ country });
    }
  }

  async function handleModeChange(mode: TunnelMode) {
    if (tunnelState.status === 'connected') return;
    if (tunnelState.status === 'error') {
      setTunnelState({ status: 'disconnected' });
    }
    await updateSettings({ mode });
  }

  async function handleTransportChange(transport: TransportMode) {
    if (tunnelState.status === 'connected') return;
    if (tunnelState.status === 'error') {
      setTunnelState({ status: 'disconnected' });
    }
    await updateSettings({ transport });
  }

  async function handlePickWireguardFile() {
    setModalError(null);
    try {
      const path = await api.pickWireguardFile();
      if (!path) return;
      const saved = await api.importWireguardFile(path);
      applySettings(saved);
      if (tunnelState.status === 'error') setTunnelState({ status: 'disconnected' });
      setModalOpen(false);
    } catch (err) {
      setModalError(String(err));
    }
  }

  async function handleImportWireguardText(raw: string, label: string) {
    setModalError(null);
    try {
      const saved = await api.importWireguardConf(raw, label);
      applySettings(saved);
      if (tunnelState.status === 'error') setTunnelState({ status: 'disconnected' });
      setModalOpen(false);
    } catch (err) {
      setModalError(String(err));
    }
  }

  async function handleRestartDiscord() {
    try {
      await api.restartDiscordNow();
      const detected = await api.detectDiscord();
      setInstallations(detected);
    } catch (err) {
      setTunnelState({ status: 'error', message: String(err) });
    }
  }

  const isConnected = tunnelState.status === 'connected';
  const isConnecting = tunnelState.status === 'connecting' || busy;
  const routeBadge = isConnected ? `BR → ${tunnelState.country}` : 'Somente Discord';

  return (
    <main className="app-shell">
      <header className="app-header">
        <div>
          <h1>Discord Tunnel</h1>
          <p className="subtitle">Split tunneling gratuito para transmissão de tela</p>
        </div>
        <span className={`route-pill ${isConnected ? 'route-pill-on' : ''}`}>
          {routeBadge}
        </span>
      </header>

      <ModeTabs
        mode={settings.mode}
        disabled={isConnected || isConnecting}
        onChange={handleModeChange}
      />

      <div className="hero-action">
        <button
          type="button"
          className={`power-btn ${isConnected ? 'power-on' : ''} ${isConnecting ? 'power-busy' : ''}`}
          disabled={isConnecting}
          onClick={() => (isConnected ? handleDisconnect() : handleConnect(false))}
        >
          <Power size={28} />
          <span>
            {isConnecting ? 'CONECTANDO...' : isConnected ? 'DESCONECTAR' : 'CONECTAR'}
          </span>
        </button>
      </div>

      {tunnelState.status === 'error' && (
        <div className="error-banner" role="alert">
          <p>{tunnelState.message}</p>
        </div>
      )}

      <StatusPanel
        state={tunnelState}
        settings={settings}
        installations={installations}
        busy={isConnecting}
        onCountryChange={handleCountryChange}
        onAutoRestartChange={(autoRestartDiscord) =>
          void updateSettings({ autoRestartDiscord })
        }
        onTransportChange={handleTransportChange}
        onRestartDiscord={() => void handleRestartDiscord()}
      />

      <footer className="footer-actions">
        <button
          type="button"
          className="btn-secondary"
          disabled={isConnecting || settings.mode !== 'quick'}
          onClick={() => void handleConnect(true)}
        >
          <RefreshCw size={14} />
          <span>Trocar servidor</span>
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={isConnecting || isConnected}
          onClick={() => {
            setModalError(null);
            setModalOpen(true);
          }}
        >
          <FileKey2 size={14} />
          <span>Importar .conf</span>
        </button>
      </footer>

      <WireGuardModal
        open={modalOpen}
        error={modalError}
        onClose={() => setModalOpen(false)}
        onPickFile={handlePickWireguardFile}
        onImportText={handleImportWireguardText}
      />
    </main>
  );
}
