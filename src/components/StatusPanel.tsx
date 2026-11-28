import { Globe, Monitor, RefreshCw, ShieldAlert, Wifi } from 'lucide-react';
import {
  COUNTRY_OPTIONS,
  type AppSettings,
  type DiscordInstallation,
  type TransportMode,
  type TunnelState,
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
}: StatusPanelProps) {
  const runningInstalls = installations.filter((i) => i.running);
  const hasAny = installations.length > 0;
  const discordLabel =
    runningInstalls.length > 0
      ? `${runningInstalls.map((i) => i.channel).join(' + ')} (rodando)`
      : hasAny
        ? `${installations[0].channel} (instalado)`
        : 'Não encontrado';

  return (
    <section className="panel">
      <div className="row">
        <span className="row-label">
          <Wifi size={14} /> Status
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
            <span className="metric-key">Ping</span>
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

      {settings.mode === 'quick' ? (
        <div className="row">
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
        <div className="row">
          <span className="row-label">Perfil WireGuard</span>
          <span className="text-muted truncate">
            {settings.wireguardLabel ?? 'Nenhum .conf importado'}
          </span>
        </div>
      )}

      <div className="row">
        <label className="row-label" htmlFor="transport-select">
          <ShieldAlert size={14} /> Transporte
        </label>
        <select
          id="transport-select"
          className="select"
          value={settings.transport}
          disabled={busy || state.status === 'connected'}
          onChange={(e) => onTransportChange(e.target.value as TransportMode)}
        >
          <option value="proxy">Proxy Leve (sem Admin)</option>
          <option value="tun">TUN Completo (TCP+UDP, Admin)</option>
        </select>
      </div>

      <div className="checkbox-group">
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={settings.autoRestartDiscord}
            onChange={(e) => onSettingToggle('autoRestartDiscord', e.target.checked)}
          />
          <span>Reiniciar Discord(s) automaticamente ao conectar</span>
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={settings.autoReconnect}
            onChange={(e) => onSettingToggle('autoReconnect', e.target.checked)}
          />
          <span>Reconectar automaticamente se o servidor cair</span>
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={settings.startWithWindows}
            onChange={(e) => onSettingToggle('startWithWindows', e.target.checked)}
          />
          <span>Iniciar com o Windows (minimizado na bandeja)</span>
        </label>

        {settings.startWithWindows && (
          <label className="checkbox-row checkbox-indent">
            <input
              type="checkbox"
              checked={settings.autoConnectOnStart}
              onChange={(e) => onSettingToggle('autoConnectOnStart', e.target.checked)}
            />
            <span>Conectar túnel automaticamente ao iniciar (Proxy Leve)</span>
          </label>
        )}
      </div>
    </section>
  );
}
