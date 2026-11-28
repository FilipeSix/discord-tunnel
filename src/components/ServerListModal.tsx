import { RefreshCw, X } from 'lucide-react';
import type { QuickServerSummary } from '../types';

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
  if (!open) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Servidores gratuitos">
      <div className="modal-card">
        <div className="modal-header">
          <h2>Servidores gratuitos (VPNGate)</h2>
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

        {loading && <p className="text-muted">Consultando servidores disponíveis...</p>}
        {error && <p className="error-text">{error}</p>}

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
                <span className="country-tag">{srv.countryShort}</span>
                <div className="server-item-text">
                  <strong>{srv.hostname}</strong>
                  <span>
                    {srv.countryLong} · {srv.protocol}
                  </span>
                </div>
              </div>
              <div className="server-item-stats">
                <strong>{srv.speedMbps} Mbps</strong>
                <span>{srv.pingMs} ms</span>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
