import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { WireGuardModal } from './WireGuardModal';
import type { ProfileTestResult } from '../types';

function setup(onTestProfile: (id: string) => Promise<ProfileTestResult>) {
  const onSelectProfile = vi.fn(async () => {});
  const onCancelTest = vi.fn(async () => {});
  render(<WireGuardModal open error={null} onClose={vi.fn()} onPickFile={vi.fn()}
    onImportText={vi.fn()} profiles={[{ id: 'a', label: 'Spiky' }, { id: 'b', label: 'Stable' }]}
    selectedProfileId="a" onSelectProfile={onSelectProfile}
    onTestProfile={onTestProfile} onCancelTest={onCancelTest} />);
  return { onSelectProfile, onCancelTest };
}

describe('WireGuard route comparison', () => {
  it('compares sequentially and recommends stability without changing the selected profile', async () => {
    const test = vi.fn(async (id: string): Promise<ProfileTestResult> => ({
      profileId: id, latencyMs: id === 'a' ? 30 : 80, country: 'US', error: null,
      quality: { medianMs: id === 'a' ? 30 : 80, variationMs: id === 'a' ? 700 : 4, successfulSamples: 3, failedSamples: 0 },
    }));
    const { onSelectProfile } = setup(test);
    fireEvent.click(screen.getByRole('button', { name: 'Comparar todos os perfis' }));
    await waitFor(() => expect(test).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole('button', { name: /Usar melhor resultado/ })).toBeEnabled());
    expect(test.mock.calls.map(([id]) => id)).toEqual(['a', 'b']);
    expect(onSelectProfile).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /Usar melhor resultado/ }));
    await waitFor(() => expect(onSelectProfile).toHaveBeenCalledWith('b', false));
  });

  it('cancels the batch and ignores a late first result without starting the next profile', async () => {
    let finish!: (result: ProfileTestResult) => void;
    const test = vi.fn(() => new Promise<ProfileTestResult>((resolve) => { finish = resolve; }));
    const { onCancelTest } = setup(test);
    fireEvent.click(screen.getByRole('button', { name: 'Comparar todos os perfis' }));
    await waitFor(() => expect(test).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByRole('button', { name: 'Cancelar teste' }));
    await waitFor(() => expect(onCancelTest).toHaveBeenCalledOnce());
    await act(async () => { finish({ profileId: 'a', latencyMs: 1, country: 'US', error: null }); });
    expect(test).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('button', { name: /Usar melhor resultado/ })).not.toBeInTheDocument();
  });

  it('continues after an unavailable profile and does not recommend an insufficient sample', async () => {
    const test = vi.fn(async (id: string): Promise<ProfileTestResult> => {
      if (id === 'a') throw new Error('Unavailable');
      return { profileId: id, latencyMs: 10, country: 'US', error: null,
        quality: { medianMs: 10, variationMs: 0, successfulSamples: 1, failedSamples: 2 } };
    });
    setup(test);
    fireEvent.click(screen.getByRole('button', { name: 'Comparar todos os perfis' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Comparar todos os perfis' })).toBeEnabled());
    expect(test).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('button', { name: /Usar melhor resultado/ })).not.toBeInTheDocument();
  });
});
