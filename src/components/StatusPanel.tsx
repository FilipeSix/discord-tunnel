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
  onAutoRestartChange: (enabled: boolean) => void;
  onTransportChange: (transport: TransportMode) => void;
  onRestartDiscord: () => void;
}

export function StatusPanel({
  state,
  settings,
  installations,
  busy,
  onCountryChange,
  onAutoRestartChange,
  onTransportChange,
  onRestartDiscord,
}: StatusPanelProps) {
  const primary = installations.find((i) => i.running) ?? installations[0];
  const discordLabel = primary
    ? `${primary.channel} (${primary.running ? 'rodando' : 'instalado'})`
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

      {state.status === 'connecting' && (
        <p className="hint-line">{state.step}</p>
      )}

      {state.status === 'connected' && (
        <div className="metrics">
          <div>
            <span className="metric-key">IP de saída</span>
            <strong className="metric-val">{state.exitIp}</strong>
          </div>
          <div>
            <span className="metric-key">Latência</span>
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
          <span className={primary?.running ? 'text-ok' : 'text-muted'}>
            {discordLabel}
          </span>
          {primary && (
            <button
              type="button"
              className="icon-btn"
              title="Reiniciar Discord agora"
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
          <option value="proxy">Proxy Leve (sem Admin, 0 impacto em jogos)</option>
          <option value="tun">TUN Completo (TCP+UDP, pede Admin)</option>
        </select>
      </div>

      <label className="checkbox-row">
        <input
          type="checkbox"
          checked={settings.autoRestartDiscord}
          onChange={(e) => onAutoRestartChange(e.target.checked)}
        />
        <span>Reiniciar Discord automaticamente ao conectar/desconectar</span>
      </label>
    </section>
  );
}
