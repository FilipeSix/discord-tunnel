import { useEffect, useRef, useState } from 'react';
import { FileKey2, List, LoaderCircle, Power, RefreshCw, ShieldCheck, Terminal, X } from 'lucide-react';
import appIcon from './assets/app-icon.png';
import { tauriApi, type TunnelApi } from './api';
import { LogsModal } from './components/LogsModal';
import { ModeTabs } from './components/ModeTabs';
import { ServerListModal } from './components/ServerListModal';
import { StatusPanel } from './components/StatusPanel';
import { WireGuardModal } from './components/WireGuardModal';
import { ConnectionGlobe } from './components/ConnectionGlobe';
import type {
  AppSettings,
  DiscordInstallation,
  QuickServerSummary,
  TransportMode,
  TunnelMode,
  TunnelState,
  HealthSnapshot,
  ProfileTestResult,
} from './types';
import './App.css';

const DEFAULT_SETTINGS: AppSettings = {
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

function connectionMessage(raw: string) {
  if (raw.includes('Não foi possível confirmar o IP') || raw.includes('unexpected EOF') || raw.includes('during handshake')) {
    return 'Não foi possível verificar a conexão. Tente outro servidor; os detalhes estão nos logs de diagnóstico.';
  }
  return raw;
}

interface AppProps {
  api?: TunnelApi;
}

export default function App({ api = tauriApi }: AppProps) {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const settingsRef = useRef<AppSettings>(DEFAULT_SETTINGS);
  const [tunnelState, setTunnelState] = useState<TunnelState>({ status: 'disconnected' });
  const [installations, setInstallations] = useState<DiscordInstallation[]>([]);
  const [wgModalOpen, setWgModalOpen] = useState(false);
  const [wgModalError, setWgModalError] = useState<string | null>(null);
  const [serversModalOpen, setServersModalOpen] = useState(false);
  const [serversLoading, setServersLoading] = useState(false);
  const [serversError, setServersError] = useState<string | null>(null);
  const [servers, setServers] = useState<QuickServerSummary[]>([]);
  const [logsModalOpen, setLogsModalOpen] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthSnapshot | null>(null);
  const operationRef = useRef(0);
  const settingsRevision = useRef(0);
  const saveQueue = useRef<Promise<unknown>>(Promise.resolve());

  function applySettings(next: AppSettings) {
    settingsRef.current = next;
    setSettings(next);
  }

  useEffect(() => {
    if (settings.platform !== 'linux' || !api.frontendReady) return;
    const frame = requestAnimationFrame(() => { void api.frontendReady?.().catch(() => {}); });
    return () => cancelAnimationFrame(frame);
  }, [api, settings.platform]);

  useEffect(() => {
    let active = true;
    const listeners: (() => void)[] = [];
    let latestEvent: TunnelState | undefined;

    async function bootstrap() {
      try {
        const offState = await api.onStateChanged((next) => {
          latestEvent = next;
          if (active) setTunnelState(next);
        });
        if (!active) { offState(); return; }
        listeners.push(offState);
        const offWarning = await api.onWarning((message) => { if (active) setNotice(message); });
        if (!active) { offWarning(); return; }
        listeners.push(offWarning);
        const [loadedSettings, currentState, detected] = await Promise.all([
          api.getSettings(),
          api.getState(),
          api.detectDiscord(),
        ]);
        if (!active) return;
        applySettings(loadedSettings);
        setTunnelState(latestEvent ?? currentState);
        setInstallations(detected);
      } catch (err) {
        if (active) {
          setTunnelState({ status: 'error', message: String(err) });
        }
      }
    }

    void bootstrap();
    const interval = setInterval(() => {
      void api.getHealth().then((next) => { if (active) setHealth(next); }).catch(() => {});
      void api.detectDiscord().then((next) => { if (active) setInstallations(next); }).catch(() => {});
    }, 5000);
    return () => {
      active = false;
      clearInterval(interval);
      listeners.forEach((off) => off());
    };
  }, [api]);

  async function updateSettings(patch: Partial<AppSettings>) {
    const previous = settingsRef.current;
    const next: AppSettings = { ...settingsRef.current, ...patch };
    const revision = ++settingsRevision.current;
    applySettings(next);
    const request = saveQueue.current.then(() => api.saveSettings(next));
    saveQueue.current = request.catch(() => {});
    try {
      const saved = await request;
      if (settingsRevision.current === revision) applySettings(saved);
      return true;
    } catch (err) {
      if (settingsRevision.current === revision) {
        try { applySettings(await api.getSettings()); } catch { applySettings(previous); }
      }
      setNotice(`Não foi possível salvar a preferência: ${String(err)}`);
      return false;
    }
  }

  async function handleConnect(rotateServer = false, preferredHostname?: string) {
    const operation = ++operationRef.current;
    setBusy(true);
    setNotice(null);
    await saveQueue.current;
    if (operation !== operationRef.current) return;
    if (settingsRef.current.mode === 'wireGuard' && !settingsRef.current.hasWireguardConf) {
      setBusy(false);
      setWgModalError(null);
      setWgModalOpen(true);
      return;
    }
    setTunnelState({
      status: 'connecting',
      step: preferredHostname
        ? `Conectando em ${preferredHostname}...`
        : rotateServer
          ? 'Trocando para outro servidor fora do Brasil...'
          : 'Iniciando túnel seguro...',
    });
    try {
      const result = await api.connect(rotateServer, preferredHostname);
      if (operation !== operationRef.current) return;
      setTunnelState(result);
      void api.detectDiscord().then(setInstallations).catch(() => {});
      void api.getHealth().then(setHealth).catch(() => {});
    } catch (err) {
      if (operation === operationRef.current) {
        try {
          const current = await api.getState();
          if (operation !== operationRef.current) return;
          setTunnelState(current);
          setNotice(current.status === 'error' ? null : connectionMessage(String(err)));
        } catch { setTunnelState({ status: 'error', message: String(err) }); }
      }
    } finally {
      if (operation === operationRef.current) setBusy(false);
    }
  }

  async function handleDisconnect() {
    const operation = ++operationRef.current;
    setBusy(true);
    try {
      const result = await api.disconnect();
      if (operation !== operationRef.current) return;
      setTunnelState(result);
      setHealth(null);
      void api.detectDiscord().then(setInstallations).catch(() => {});
    } catch (err) {
      setNotice(String(err));
    } finally {
      if (operation === operationRef.current) setBusy(false);
    }
  }

  async function handleCountryChange(country: string) {
    if (tunnelState.status === 'connected' && settingsRef.current.mode === 'quick') {
      const operation = ++operationRef.current;
      applySettings({ ...settingsRef.current, country });
      setBusy(true);
      try {
        const result = await api.switchCountry(country);
        if (operation !== operationRef.current) return;
        setTunnelState(result);
      } catch (err) {
        if (operation !== operationRef.current) return;
        setNotice(String(err));
        try {
          const [current, saved] = await Promise.all([api.getState(), api.getSettings()]);
          if (operation === operationRef.current) { setTunnelState(current); applySettings(saved); }
        } catch { /* Keep the previous status until the next backend event. */ }
      } finally {
        if (operation === operationRef.current) setBusy(false);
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

  async function handleOpenServers() {
    setServersModalOpen(true);
    await refreshServers();
  }

  async function refreshServers() {
    setServersLoading(true);
    setServersError(null);
    try {
      const list = await api.listQuickServers(settingsRef.current.country);
      setServers(list);
    } catch (err) {
      setServersError(String(err));
    } finally {
      setServersLoading(false);
    }
  }

  async function handleSelectServer(hostname: string) {
    setServersModalOpen(false);
    if (settingsRef.current.mode !== 'quick') {
      if (!await updateSettings({ mode: 'quick' })) return;
    }
    await handleConnect(false, hostname);
  }

  async function handleOpenLogs() {
    setLogsModalOpen(true);
    await refreshLogs();
  }

  async function refreshLogs() {
    try {
      const lines = await api.getLogs();
      setLogs(lines);
    } catch {
      setLogs([]);
    }
  }

  async function handlePickWireguardFile(sessionOnly = false) {
    setWgModalError(null);
    try {
      await saveQueue.current;
      const saved = await api.pickAndImportWireguardFile(sessionOnly);
      if (!saved) return;
      applySettings(saved);
      if (tunnelState.status === 'error') setTunnelState({ status: 'disconnected' });
      setWgModalOpen(false);
    } catch (err) {
      setWgModalError(String(err));
    }
  }

  async function handleImportWireguardText(raw: string, label: string, sessionOnly = false) {
    setWgModalError(null);
    try {
      await saveQueue.current;
      const saved = await api.importWireguardConf(raw, label, sessionOnly);
      applySettings(saved);
      if (tunnelState.status === 'error') setTunnelState({ status: 'disconnected' });
      setWgModalOpen(false);
    } catch (err) {
      setWgModalError(String(err));
      throw err;
    }
  }

  async function handleChooseDiscord(reset = false) {
    try {
      await saveQueue.current;
      const saved = await api.pickDiscordExecutable(reset);
      if (!saved) return;
      applySettings(saved);
      setInstallations(await api.detectDiscord());
    } catch (err) { setNotice(String(err)); }
  }

  async function handleRestartDiscord() {
    try {
      await api.restartDiscordNow();
      const detected = await api.detectDiscord();
      setInstallations(detected);
    } catch (err) {
      setNotice(`Não foi possível reiniciar o Discord: ${String(err)}`);
    }
  }

  async function handleProfileSelect(id: string, remove = false) {
    setWgModalError(null);
    try { await saveQueue.current; applySettings(await api.selectWireguardProfile(id, remove)); }
    catch (err) { setWgModalError(String(err)); }
  }

  async function handleProfileTest(id: string): Promise<ProfileTestResult> {
    return api.testWireguardProfile(id);
  }

  const isConnected = tunnelState.status === 'connected';
  const isConnecting = tunnelState.status === 'connecting' || busy;
  const routeBadge = isConnected ? `BR → ${tunnelState.country}` : 'Somente Discord';

  return (
    <main className="app-shell" data-connection={isConnecting ? 'connecting' : tunnelState.status}>
      <header className="app-header">
        <div className="brand">
          <img className="brand-icon" src={appIcon} alt="" width="36" height="36" />
          <div className="brand-copy">
            <h1>Discord Tunnel</h1>
            <p className="subtitle">Uma rota para o seu Discord.</p>
          </div>
        </div>
        <div className="header-right">
          <button
            type="button"
            className="icon-btn"
            aria-label="Logs de diagnóstico"
            title="Logs do sing-box"
            onClick={() => void handleOpenLogs()}
          >
            <Terminal size={16} />
          </button>
        </div>
      </header>

      <div className="section-label"><span>CONEXÃO</span><span className={`route-pill ${isConnected ? 'route-pill-on' : ''}`}>{routeBadge}</span></div>

      <ModeTabs
        mode={settings.mode}
        disabled={isConnected || isConnecting}
        onChange={handleModeChange}
      />

      <section className={`connection-hero connection-${tunnelState.status}`} aria-label="Controle da conexão">
        <div className="hero-heading">
          <div>
            <h2>{isConnecting ? 'Preparando sua conexão' : isConnected ? 'Conexão ativa' : tunnelState.status === 'error' ? 'Vamos tentar de novo' : 'Pronto para conectar'}</h2>
            <p>{isConnecting ? 'Buscando uma rota disponível para o Discord.' : isConnected ? 'O túnel está pronto para o Discord.' : 'Escolha um destino e inicie seu túnel.'}</p>
          </div>
        </div>
        <div className="connection-stage">
        <ConnectionGlobe />
        <div className="connection-orbits" aria-hidden="true"><span /><span /><span /></div>
        <button
          type="button"
          className={`power-btn ${isConnected ? 'power-on' : ''} ${isConnecting ? 'power-busy' : ''}`}
          disabled={isConnecting}
          onClick={() => (isConnected ? handleDisconnect() : handleConnect(false))}
        >
          <span>{isConnecting ? <LoaderCircle className="spin" size={29} aria-hidden="true" /> : <Power size={29} strokeWidth={1.7} aria-hidden="true" />}<span>{isConnecting ? 'Conectando...' : isConnected ? 'Desconectar' : 'Conectar'}</span></span>
        </button>
        </div>
        {isConnecting ? <button type="button" className="cancel-link" onClick={() => void handleDisconnect()}>Cancelar conexão</button> : <p className="hero-footnote"><ShieldCheck size={13} /> Roteamento dedicado ao Discord.</p>}
      </section>

      {notice && (
        <div className="notice-banner" role="status">
          <p>{connectionMessage(notice)}</p>
          <button type="button" className="icon-btn" aria-label="Dispensar aviso" onClick={() => setNotice(null)}><X size={15} /></button>
        </div>
      )}

      {tunnelState.status === 'error' && (
        <div className="error-banner" role="alert">
          <p>{connectionMessage(tunnelState.message)}</p>
          <button type="button" className="btn-secondary" onClick={() => void handleOpenLogs()}>Ver diagnóstico</button>
        </div>
      )}

      <StatusPanel
        state={tunnelState}
        settings={settings}
        installations={installations}
        busy={isConnecting}
        onCountryChange={handleCountryChange}
        onSettingToggle={(key, value) => void updateSettings({ [key]: value })}
        onTransportChange={handleTransportChange}
        onRestartDiscord={() => void handleRestartDiscord()}
        health={health}
        onChooseDiscord={(reset) => void handleChooseDiscord(reset)}
      />

      <footer className="footer-actions footer-3">
        <button
          type="button"
          className="btn-secondary"
          disabled={isConnecting || settings.mode !== 'quick'}
          onClick={() => void handleOpenServers()}
        >
          <List size={14} />
          <span>Servidores</span>
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={isConnecting || settings.mode !== 'quick'}
          onClick={() => void handleConnect(true)}
        >
          <RefreshCw size={14} />
          <span>Trocar</span>
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={isConnecting || isConnected}
          aria-label="Perfis WireGuard: importar .conf"
          onClick={() => {
            setWgModalError(null);
            setWgModalOpen(true);
          }}
        >
          <FileKey2 size={14} />
          <span>Perfis</span>
        </button>
      </footer>

      <div className="app-meta"><span>{settings.platform === 'linux' ? 'LINUX · GRATUITO' : 'GRATUITO · SEM ANÚNCIOS'}</span><span>v0.5.0</span></div>

      <WireGuardModal
        open={wgModalOpen}
        error={wgModalError}
        onClose={() => setWgModalOpen(false)}
        onPickFile={handlePickWireguardFile}
        onImportText={handleImportWireguardText}
        profiles={settings.wireguardProfiles ?? []}
        selectedProfileId={settings.selectedWireguardProfileId ?? null}
        onSelectProfile={handleProfileSelect}
        onTestProfile={handleProfileTest}
        onCancelTest={() => api.cancelProfileTest()}
      />

      <ServerListModal
        open={serversModalOpen}
        loading={serversLoading}
        error={serversError}
        servers={servers}
        onClose={() => setServersModalOpen(false)}
        onRefresh={() => void refreshServers()}
        onSelect={(hostname) => void handleSelectServer(hostname)}
      />

      <LogsModal
        open={logsModalOpen}
        logs={logs}
        onClose={() => setLogsModalOpen(false)}
        onRefresh={() => void refreshLogs()}
      />
    </main>
  );
}
