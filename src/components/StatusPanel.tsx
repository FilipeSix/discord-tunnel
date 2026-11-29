import { Activity, ChevronDown, Globe, Monitor, RefreshCw, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import {
  COUNTRY_OPTIONS,
  type AppSettings,
  type DiscordInstallation,
  type TransportMode,
  type TunnelState,
  type HealthSnapshot,
} from '../types';

interface StatusPanelProps {
  state: TunnelState;
  settings: AppSettings;
  installations: DiscordInstallation[];
  busy: boolean;
  onCountryChange: (country: string) => void;
  onSettingToggle: (
    key: 'autoRestartDiscord' | 'autoReconnect' | 'startWithWindows' | 'autoConnectOnStart',
    value: boolean,
  ) => void;
  onTransportChange: (transport: TransportMode) => void;
  onRestartDiscord: () => void;
  onChooseDiscord: (reset?: boolean) => void;
  health?: HealthSnapshot | null;
}

export function StatusPanel({
  state,
  settings,
  installations,
  busy,
  onCountryChange,
  onSettingToggle,
  onTransportChange,
  onRestartDiscord,
  onChooseDiscord,
  health,
}: StatusPanelProps) {
  const isLinux = settings.platform === 'linux';
  const tunAvailable = settings.tunAvailable ?? true;
  const runningInstalls = installations.filter((i) => i.running);
  const hasAny = installations.length > 0;
  const discordLabel =
    runningInstalls.length > 0
      ? `${runningInstalls.map((i) => i.channel).join(' + ')} (rodando)`
      : hasAny
        ? `${installations[0].channel} (instalado)`
        : 'Não encontrado';

  return (
    <div className="status-stack">
    <section className="panel connection-panel">
      <div className="row panel-header">
        <span className="row-label">
          <Activity size={14} /> Detalhes da conexão
        </span>
        <span className={`badge badge-${state.status}`}>
          {state.status === 'disconnected' && 'Desconectado'}
          {state.status === 'connecting' && 'Conectando...'}
          {state.status === 'connected' && `Conectado (${state.country})`}
          {state.status === 'error' && 'Falha na conexão'}
        </span>
      </div>

      {state.status === 'connecting' && <p className="hint-line">{state.step}</p>}

      {state.status === 'connected' && (
        <div className="metrics">
          <div>
            <span className="metric-key">IP de saída</span>
            <strong className="metric-val">{state.exitIp}</strong>
          </div>
          <div>
            <span className="metric-key">Latência de teste HTTPS</span>
            <strong className="metric-val">{state.latencyMs} ms</strong>
          </div>
          <div>
            <span className="metric-key">Servidor</span>
            <strong className="metric-val truncate" title={state.serverName}>
              {state.serverName}
            </strong>
          </div>
        </div>
      )}

      {state.status === 'connected' && (
        <>
          <p className={`health-line ${health?.status === 'degraded' ? 'health-degraded' : ''}`} role="status">
            {health?.message ?? 'Túnel verificado. A qualidade da chamada depende da conexão com o Discord.'}
          </p>
          {health?.checkedAt && <small className="text-muted">Última verificação: {new Date(health.checkedAt * 1000).toLocaleTimeString('pt-BR')}</small>}
          {settings.mode === 'quick' && settings.country !== 'AUTO' && state.country !== settings.country && (
            <p className="health-line health-degraded" role="status">
              Não foi possível usar o país solicitado ({settings.country}). Conectado pela alternativa {state.country}.
            </p>
          )}
        </>
      )}

      {state.status === 'connected' && <details className="manual-check">
        <summary>Verificar chamada e transmissão no Discord</summary>
        <ol>
          <li>Entre em uma chamada e confirme que você escuta e é ouvido.</li>
          <li>Compartilhe uma tela por pelo menos 10 minutos e peça para outra pessoa confirmar áudio, imagem e travamentos.</li>
          <li>Confira se jogos e navegador continuam funcionando normalmente.</li>
          <li>Ao desconectar o túnel, confirme que o Discord volta a funcionar pela conexão normal.</li>
        </ol>
        <p>O teste automático verifica o túnel; estes passos verificam a experiência real no Discord.</p>
      </details>}

      <div className="row">
        <span className="row-label">
          <Monitor size={14} /> Discord
        </span>
        <div className="discord-status">
          <span className={runningInstalls.length > 0 ? 'text-ok' : 'text-muted'}>
            {discordLabel}
          </span>
          {hasAny && (
            <button
              type="button"
              className="icon-btn"
              title="Reiniciar Discord(s) agora"
              disabled={busy}
              onClick={onRestartDiscord}
            >
              <RefreshCw size={13} />
            </button>
          )}
        </div>
      </div>

      <div className="field-grid">
      {settings.mode === 'quick' ? (
        <div className="field">
          <label className="row-label" htmlFor="country-select">
            <Globe size={14} /> País
          </label>
          <select
            id="country-select"
            className="select"
            value={settings.country}
            disabled={busy}
            onChange={(e) => onCountryChange(e.target.value)}
          >
            {COUNTRY_OPTIONS.map((opt) => (
              <option key={opt.code} value={opt.code}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      ) : (
        <div className="field">
          <span className="row-label">Perfil WireGuard</span>
          <span className="text-muted truncate">
            {settings.wireguardLabel ?? 'Nenhum .conf importado'}
          </span>
        </div>
      )}

      <div className="field">
        <label className="row-label" htmlFor="transport-select">
          <ShieldCheck size={14} /> Transporte
        </label>
        <select
          id="transport-select"
          className="select"
          value={settings.transport}
          disabled={busy || state.status === 'connected'}
          onChange={(e) => onTransportChange(e.target.value as TransportMode)}
        >
          <option value="proxy">Proxy leve · sem admin</option>
          <option value="tun" disabled={!tunAvailable}>{tunAvailable ? 'TUN · TCP + UDP' : 'TUN · indisponível no Linux'}</option>
        </select>
      </div>
      </div>
      {isLinux && <p className="health-line">{settings.tunUnavailableReason ?? (tunAvailable ? 'Linux: TUN disponível com autorização Polkit. Proxy leve aceita Discord nativo, Flatpak e Snap.' : 'Linux: Proxy leve disponível. Instale o pacote nativo e Polkit para usar TUN.')}</p>}
    </section>

    <details className="panel preferences-panel">
      <summary className="panel-header"><span><SlidersHorizontal size={14} aria-hidden="true" /> Preferências</span><ChevronDown className="disclosure-chevron" size={14} aria-hidden="true" /></summary>
      <div className="checkbox-group">
        <div className="field">
          <span className="row-label">Executável do Discord</span>
          <small className="text-muted executable-path">{settings.customDiscordPath ?? 'Detecção automática'}</small>
          <div className="profile-actions">
            <button type="button" className="btn-secondary" disabled={busy || state.status === 'connected'} onClick={() => onChooseDiscord(false)}>Escolher executável</button>
            {settings.customDiscordPath && <button type="button" className="btn-secondary" disabled={busy || state.status === 'connected'} onClick={() => onChooseDiscord(true)}>Usar detecção automática</button>}
          </div>
        </div>
        <label className="checkbox-row">
          <input
            type="checkbox"
            aria-label="Reiniciar Discord(s) automaticamente ao conectar"
            checked={settings.autoRestartDiscord}
            onChange={(e) => onSettingToggle('autoRestartDiscord', e.target.checked)}
          />
          <span className="preference-copy"><strong>Reiniciar o Discord</strong><small>Aplicar a rota ao conectar</small></span>
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            aria-label="Reconectar automaticamente se o servidor cair"
            checked={settings.autoReconnect}
            disabled={settings.transport === 'tun'}
            onChange={(e) => onSettingToggle('autoReconnect', e.target.checked)}
          />
          <span className="preference-copy"><strong>Reconexão automática</strong><small>{settings.transport === 'tun' ? 'No TUN, reconecte com permissão de admin' : 'Recuperar a conexão se o servidor cair'}</small></span>
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            aria-label={isLinux ? 'Iniciar com a sessão (minimizado na bandeja)' : 'Iniciar com o Windows (minimizado na bandeja)'}
            checked={settings.startWithWindows}
            onChange={(e) => onSettingToggle('startWithWindows', e.target.checked)}
          />
          <span className="preference-copy"><strong>{isLinux ? 'Iniciar com a sessão' : 'Iniciar com o Windows'}</strong><small>Abrir minimizado na bandeja</small></span>
        </label>

        {settings.startWithWindows && (
          <label className="checkbox-row checkbox-indent">
            <input
              type="checkbox"
              aria-label="Conectar túnel automaticamente ao iniciar (Proxy Leve)"
              checked={settings.autoConnectOnStart}
              onChange={(e) => onSettingToggle('autoConnectOnStart', e.target.checked)}
            />
            <span className="preference-copy"><strong>Conectar ao iniciar</strong><small>Disponível no Proxy leve</small></span>
          </label>
        )}
      </div>
    </details>
    </div>
  );
}
