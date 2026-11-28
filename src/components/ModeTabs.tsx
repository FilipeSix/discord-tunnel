import { Shield, Zap } from 'lucide-react';
import type { TunnelMode } from '../types';

interface ModeTabsProps {
  mode: TunnelMode;
  disabled: boolean;
  onChange: (mode: TunnelMode) => void;
}

export function ModeTabs({ mode, disabled, onChange }: ModeTabsProps) {
  return (
    <div className="mode-tabs" role="tablist" aria-label="Modo de conexão">
      <button
        type="button"
        role="tab"
        aria-selected={mode === 'quick'}
        className={`mode-tab ${mode === 'quick' ? 'active' : ''}`}
        disabled={disabled}
        onClick={() => onChange('quick')}
      >
        <Zap size={16} />
        <span><strong>Rápido</strong><small>Sem conta</small></span>
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={mode === 'wireGuard'}
        className={`mode-tab ${mode === 'wireGuard' ? 'active' : ''}`}
        disabled={disabled}
        onClick={() => onChange('wireGuard')}
      >
        <Shield size={16} />
        <span><strong>WireGuard</strong><small>Seu perfil .conf</small></span>
      </button>
    </div>
  );
}
