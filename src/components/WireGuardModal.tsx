import { useState } from 'react';
import { FileUp, X } from 'lucide-react';

interface WireGuardModalProps {
  open: boolean;
  error: string | null;
  onClose: () => void;
  onPickFile: () => Promise<void>;
  onImportText: (raw: string, label: string) => Promise<void>;
}

export function WireGuardModal({
  open,
  error,
  onClose,
  onPickFile,
  onImportText,
}: WireGuardModalProps) {
  const [pasted, setPasted] = useState('');
  const [saving, setSaving] = useState(false);

  if (!open) return null;

  async function handlePasteSubmit() {
    if (!pasted.trim()) return;
    setSaving(true);
    try {
      await onImportText(pasted, 'proton-wireguard.conf');
      setPasted('');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Importar WireGuard">
      <div className="modal-card">
        <div className="modal-header">
          <h2>Importar WireGuard (.conf)</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Fechar">
            <X size={16} />
          </button>
        </div>

        <ol className="guide-list">
          <li>Crie uma conta gratuita no <strong>Proton VPN Free</strong> (dados ilimitados).</li>
          <li>No painel web, vá em <strong>Downloads → WireGuard</strong>.</li>
          <li>Escolha um servidor grátis fora do Brasil (ex.: <strong>US</strong> ou <strong>NL</strong>) e clique em <strong>Create</strong>.</li>
          <li>Importe o arquivo <code>.conf</code> baixado abaixo:</li>
        </ol>

        <button
          type="button"
          className="btn-primary full-width"
          onClick={onPickFile}
          disabled={saving}
        >
          <FileUp size={15} />
          <span>Escolher arquivo .conf</span>
        </button>

        <div className="divider">ou cole o conteúdo do .conf</div>

        <textarea
          className="conf-textarea"
          rows={5}
          placeholder="[Interface]&#10;PrivateKey = ...&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = ..."
          value={pasted}
          onChange={(e) => setPasted(e.target.value)}
        />

        {error && <p className="error-text">{error}</p>}

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancelar
          </button>
          <button
            type="button"
            className="btn-primary"
            disabled={saving || !pasted.trim()}
            onClick={handlePasteSubmit}
          >
            Salvar configuração
          </button>
        </div>
      </div>
    </div>
  );
}
