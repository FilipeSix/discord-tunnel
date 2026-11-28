import { useState } from 'react';
import { Copy, RefreshCw, X } from 'lucide-react';
import { useModalFocus } from './useModalFocus';

interface LogsModalProps {
  open: boolean;
  logs: string[];
  onClose: () => void;
  onRefresh: () => void;
}

export function LogsModal({ open, logs, onClose, onRefresh }: LogsModalProps) {
  const [copied, setCopied] = useState(false);
  const modalRef = useModalFocus(open, onClose);

  if (!open) return null;

  async function handleCopy() {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(logs.join('\n'));
        setCopied(true);
        setTimeout(() => setCopied(false), 1800);
      }
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Logs de diagnóstico">
      <div className="modal-card modal-wide" ref={modalRef}>
        <div className="modal-header">
          <h2>Diagnóstico</h2>
          <div className="modal-header-actions">
            <button
              type="button"
              className="icon-btn"
              onClick={onRefresh}
              aria-label="Atualizar logs"
              title="Atualizar logs"
            >
              <RefreshCw size={15} />
            </button>
            <button type="button" className="icon-btn" onClick={onClose} aria-label="Fechar">
              <X size={16} />
            </button>
          </div>
        </div>

        <p className="server-explanation text-muted">Histórico desta sessão. Credenciais são ocultadas antes de exibir ou copiar os registros.</p>

        <pre className="logs-box">
          {logs.length > 0
            ? logs.join('\n')
            : 'Nenhum log registrado nesta sessão ainda. Conecte o túnel para capturar eventos.'}
        </pre>

        <div className="modal-actions">
          <button
            type="button"
            className="btn-secondary"
            disabled={logs.length === 0}
            onClick={() => void handleCopy()}
          >
            <Copy size={14} />
            <span>{copied ? 'Copiado!' : 'Copiar logs'}</span>
          </button>
          <button type="button" className="btn-primary" onClick={onClose}>
            Fechar
          </button>
        </div>
      </div>
    </div>
  );
}
