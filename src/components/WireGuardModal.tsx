import { useEffect, useRef, useState } from 'react';
import { ChevronDown, FileUp, X } from 'lucide-react';
import type { WireGuardProfile, ProfileTestResult } from '../types';
import { useModalFocus } from './useModalFocus';

interface WireGuardModalProps {
  open: boolean;
  error: string | null;
  onClose: () => void;
  onPickFile: (sessionOnly?: boolean) => Promise<void>;
  onImportText: (raw: string, label: string, sessionOnly?: boolean) => Promise<void>;
  profiles: WireGuardProfile[];
  selectedProfileId: string | null;
  onSelectProfile: (id: string, remove?: boolean) => Promise<void>;
  onTestProfile: (id: string) => Promise<ProfileTestResult>;
  onCancelTest: () => Promise<void>;
}

export function WireGuardModal({
  open,
  error,
  onClose,
  onPickFile,
  onImportText,
  profiles,
  selectedProfileId,
  onSelectProfile,
  onTestProfile,
  onCancelTest,
}: WireGuardModalProps) {
  const [pasted, setPasted] = useState('');
  const [sessionOnly, setSessionOnly] = useState(false);
  const [saving, setSaving] = useState(false);
  const [label, setLabel] = useState('proton-wireguard.conf');
  const [testing, setTesting] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, ProfileTestResult>>({});
  const testRun = useRef(0);
  const modalRef = useModalFocus(open, onClose, saving || !!testing);
  useEffect(() => { if (open) setResults({}); else setPasted(''); }, [open]);

  if (!open) return null;

  async function handlePasteSubmit() {
    if (!pasted.trim()) return;
    setSaving(true);
    try {
      await onImportText(pasted, label.trim() || 'wireguard.conf', sessionOnly);
      setPasted('');
    } catch {
      // Keep the pasted configuration available for correction when validation fails.
    } finally {
      setSaving(false);
    }
  }

  async function testProfile(id: string) {
    await testProfiles([id]);
  }

  async function testProfiles(ids: string[]) {
    const run = ++testRun.current;
    if (ids.length > 1) setResults({});
    setTesting(ids[0] ?? null);
    try {
      for (const id of ids) {
        if (run !== testRun.current) break;
        setTesting(id);
        try {
          const result = await onTestProfile(id);
          if (run === testRun.current) setResults((prev) => ({ ...prev, [id]: result }));
        } catch (err) {
          if (run === testRun.current) setResults((prev) => ({ ...prev, [id]: { profileId: id, latencyMs: null, country: null, error: String(err) } }));
        }
      }
    } finally { if (run === testRun.current) setTesting(null); }
  }

  async function cancelTest() {
    ++testRun.current;
    try { await onCancelTest(); } catch { /* The main diagnostic remains available if the backend is unavailable. */ }
    finally { setTesting(null); }
  }

  function score(result: ProfileTestResult) {
    if (result.quality) {
      if (result.quality.successfulSamples < 2 || result.quality.medianMs == null) return Infinity;
      return result.quality.medianMs + (result.quality.variationMs ?? 0) / 2 + result.quality.failedSamples * 250;
    }
    return result.latencyMs ?? Infinity;
  }
  const best = Object.values(results).filter((r) => Number.isFinite(score(r)) && !r.error && profiles.some((p) => p.id === r.profileId)).sort((a, b) => score(a) - score(b))[0];

  async function chooseProfile(id: string, remove = false) {
    setSaving(true);
    try { await onSelectProfile(id, remove); } finally { setSaving(false); }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Importar WireGuard">
      <div className="modal-card" ref={modalRef}>
        <div className="modal-header">
          <h2>Perfis WireGuard</h2>
          <button type="button" className="icon-btn" onClick={onClose} disabled={!!testing || saving} aria-label="Fechar">
            <X size={16} />
          </button>
        </div>

        {profiles.length > 0 && <section className="profile-list" aria-label="Perfis WireGuard salvos">
          <p className="text-muted">Compare acesso HTTPS ao Discord por túneis separados, sem reiniciar a chamada atual. São três amostras por perfil; não medem upload nem o ping da voz. Cada perfil pode levar até 40 segundos.</p>
          {profiles.length > 1 && <button type="button" className="btn-secondary" disabled={saving || !!testing} onClick={() => void testProfiles(profiles.map((p) => p.id))}>Comparar todos os perfis</button>}
          {profiles.map((profile) => <div className="profile-item" key={profile.id}>
            <strong>{profile.label}{profile.sessionOnly ? ' · nesta sessão' : ''}{selectedProfileId === profile.id ? ' · selecionado' : ''}</strong>
            <div className="profile-actions">
              <button type="button" className="btn-secondary" disabled={saving || !!testing} onClick={() => void chooseProfile(profile.id)}>Usar</button>
              <button type="button" className="btn-secondary" disabled={saving || !!testing} onClick={() => void testProfile(profile.id)}>{testing === profile.id ? 'Testando...' : 'Testar'}</button>
              <button type="button" className="btn-secondary" disabled={saving || !!testing} onClick={() => void chooseProfile(profile.id, true)}>Remover</button>
            </div>
            {results[profile.id] && <small className={results[profile.id].error ? 'error-text' : 'text-ok'}>{results[profile.id].error ? 'Falha na conexão. Verifique o perfil ou teste novamente.' : `${results[profile.id].latencyMs} ms HTTPS · ${results[profile.id].country}${results[profile.id].quality ? ` · ${results[profile.id].quality!.successfulSamples}/3 respostas · variação ${results[profile.id].quality!.variationMs ?? '—'} ms` : ''}`}</small>}
          </div>)}
          {testing && <button type="button" className="btn-secondary" onClick={() => void cancelTest()}>Cancelar teste</button>}
          {best && <button type="button" className="btn-secondary" disabled={!!testing || saving} onClick={() => void chooseProfile(best.profileId)}>Usar melhor resultado entre os perfis testados</button>}
        </section>}

        <details className="import-guide"><summary>Como obter um perfil gratuito <ChevronDown size={14} aria-hidden="true" /></summary><ol className="guide-list">
          <li>Crie uma conta gratuita no <strong>Proton VPN Free</strong> (dados ilimitados).</li>
          <li>No painel web, vá em <strong>Downloads → WireGuard</strong>.</li>
          <li>Escolha um servidor grátis fora do Brasil (ex.: <strong>US</strong> ou <strong>NL</strong>) e clique em <strong>Create</strong>.</li>
          <li>Importe o arquivo <code>.conf</code> baixado abaixo:</li>
        </ol></details>

        <label className="checkbox-row">
          <input type="checkbox" checked={sessionOnly} disabled={saving || !!testing} onChange={(e) => setSessionOnly(e.target.checked)} />
          <span className="preference-copy"><strong>Usar somente nesta sessão</strong><small>Não guardar o perfil no chaveiro. Será necessário importar novamente ao fechar o app.</small></span>
        </label>

        <button
          type="button"
          className="btn-primary full-width"
          onClick={async () => { setSaving(true); try { await onPickFile(sessionOnly); } finally { setSaving(false); } }}
          disabled={saving || !!testing}
        >
          <FileUp size={15} />
          <span>Escolher arquivo .conf</span>
        </button>

        <div className="divider">ou cole o conteúdo do .conf</div>

        <label className="text-muted" htmlFor="profile-label">Nome do perfil</label>
        <input id="profile-label" className="select" value={label} maxLength={120} disabled={saving || !!testing} onChange={(e) => setLabel(e.target.value)} />

        <textarea
          className="conf-textarea"
          rows={5}
          placeholder="[Interface]&#10;PrivateKey = ...&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = ..."
          value={pasted}
          onChange={(e) => setPasted(e.target.value)}
          disabled={saving || !!testing}
        />

        {error && <p className="error-text">{error}</p>}

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={saving || !!testing}>
            Cancelar
          </button>
          <button
            type="button"
            className="btn-primary"
            disabled={saving || !!testing || !pasted.trim()}
            onClick={handlePasteSubmit}
          >
            {sessionOnly ? 'Usar nesta sessão' : 'Salvar configuração'}
          </button>
        </div>
      </div>
    </div>
  );
}
