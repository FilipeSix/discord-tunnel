import { LoaderCircle, RefreshCw, X } from 'lucide-react';
import type { QuickServerSummary } from '../types';
import { useModalFocus } from './useModalFocus';

interface ServerListModalProps {
  open: boolean;
  loading: boolean;
  error: string | null;
  servers: QuickServerSummary[];
  onClose: () => void;
  onRefresh: () => void;
  onSelect: (hostname: string) => void;
}

export function ServerListModal({
  open,
  loading,
  error,
  servers,
  onClose,
  onRefresh,
  onSelect,
}: ServerListModalProps) {
  const modalRef = useModalFocus(open, onClose);
  if (!open) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Servidores gratuitos">
      <div className="modal-card" ref={modalRef}>
        <div className="modal-header">
          <h2>Servidores</h2>
          <div className="modal-header-actions">
            <button
              type="button"
              className="icon-btn"
              onClick={onRefresh}
              disabled={loading}
              aria-label="Atualizar servidores"
              title="Atualizar lista"
            >
              <RefreshCw size={15} />
            </button>
            <button type="button" className="icon-btn" onClick={onClose} aria-label="Fechar">
              <X size={16} />
            </button>
          </div>
        </div>

        {loading && <p className="loading-note" role="status"><LoaderCircle className="spin" size={15} /> Consultando servidores disponíveis...</p>}
        {error && <p className="error-text">{error}</p>}
        <p className="text-muted server-explanation">Rede gratuita VPNGate. A latência local usa até três amostras TCP. A variação e as falhas são desses testes, não da voz. Os Mbps são informados pelo servidor.</p>

        {!loading && !error && servers.length === 0 && (
          <p className="text-muted">Nenhum servidor encontrado no momento.</p>
        )}

        <div className="server-list">
          {servers.map((srv) => (
            <button
              key={`${srv.hostname}-${srv.ip}`}
              type="button"
              className="server-item"
              onClick={() => onSelect(srv.hostname)}
            >
              <div className="server-item-main">
                <span className="country-tag" data-country={srv.countryShort} title={srv.countryLong}>{srv.countryShort}</span>
                <div className="server-item-text">
                  <strong>{srv.hostname}</strong>
                  <span>
                    {srv.countryLong} · {srv.protocol}
                  </span>
                </div>
              </div>
              <div className="server-item-stats">
                <strong>{srv.measuredLatencyMs != null ? `${srv.measuredLatencyMs} ms local` : 'Sem medição local'}</strong>
                {srv.variationMs != null && <span>Variação: {srv.variationMs} ms</span>}
                {srv.successfulSamples != null && <span>{srv.successfulSamples}/3 respostas TCP{srv.failedSamples ? ` · ${srv.failedSamples} falhas` : ''}</span>}
                <span>{srv.speedMbps} Mbps informados</span>
                <span>{srv.pingMs} ms informados</span>
                {!!srv.successfulConnections && <span>{srv.successfulConnections} {srv.successfulConnections === 1 ? 'conexão bem-sucedida' : 'conexões bem-sucedidas'}</span>}
                {srv.coolingDown && <span className="health-degraded">Falha recente</span>}
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
