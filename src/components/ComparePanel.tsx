import { useMemo, useState } from 'react';
import { Eye, EyeOff, Plus, Trash2 } from 'lucide-react';
import { evaluatePassword } from '../utils/passwordAnalyzer';

interface CompareSlot {
  id: number;
  value: string;
  revealed: boolean;
}

const TIER_COLORS: Record<string, string> = {
  empty: 'var(--tier-empty)',
  very_weak: 'var(--tier-very-weak)',
  weak: 'var(--tier-weak)',
  fair: 'var(--tier-fair)',
  strong: 'var(--tier-strong)',
  very_strong: 'var(--tier-very-strong)',
};

export function ComparePanel() {
  const [slots, setSlots] = useState<CompareSlot[]>([
    { id: 1, value: '', revealed: false },
    { id: 2, value: '', revealed: false },
  ]);

  const results = useMemo(
    () => slots.map((slot) => ({ slot, analysis: evaluatePassword(slot.value) })),
    [slots],
  );

  const nonEmptyCount = results.filter((r) => r.analysis.length > 0).length;
  const maxEntropy =
    nonEmptyCount >= 2
      ? Math.max(...results.map((r) => (r.analysis.length > 0 ? r.analysis.effectiveEntropyBits : -1)))
      : -1;

  const updateValue = (id: number, value: string) => {
    setSlots((prev) => prev.map((s) => (s.id === id ? { ...s, value } : s)));
  };

  const toggleReveal = (id: number) => {
    setSlots((prev) => prev.map((s) => (s.id === id ? { ...s, revealed: !s.revealed } : s)));
  };

  const addSlot = () => {
    if (slots.length >= 4) return;
    const nextId = Math.max(0, ...slots.map((s) => s.id)) + 1;
    setSlots((prev) => [...prev, { id: nextId, value: '', revealed: false }]);
  };

  const removeSlot = (id: number) => {
    if (slots.length <= 2) return;
    setSlots((prev) => prev.filter((s) => s.id !== id));
  };

  const clearAll = () => {
    setSlots((prev) => prev.map((s) => ({ ...s, value: '' })));
  };

  return (
    <section className="panel panel-hero" aria-labelledby="compare-heading">
      <div className="input-label-row" style={{ marginBottom: 16 }}>
        <div>
          <h2 id="compare-heading" className="panel-title">
            Side-by-side comparison
          </h2>
          <p className="panel-subtitle" style={{ margin: 0 }}>
            Compare up to 4 candidate passwords locally to pick the strongest option.
          </p>
        </div>
        <div className="quick-actions">
          <button
            id="compare-clear-btn"
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={clearAll}
            disabled={nonEmptyCount === 0}
          >
            Clear all
          </button>
          <button
            id="compare-add-btn"
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={addSlot}
            disabled={slots.length >= 4}
          >
            <Plus size={14} />
            <span>Add slot</span>
          </button>
        </div>
      </div>

      <div className="compare-list">
        {results.map(({ slot, analysis }, index) => {
          const isWinner =
            nonEmptyCount >= 2 &&
            analysis.length > 0 &&
            analysis.effectiveEntropyBits === maxEntropy;
          const offlineFast = analysis.crackTimes.find((c) => c.id === 'offline_fast');

          return (
            <div
              key={slot.id}
              className={`compare-row ${isWinner ? 'is-winner' : ''}`}
            >
              <div className="compare-input-wrap">
                <input
                  id={`compare-input-${slot.id}`}
                  type={slot.revealed ? 'text' : 'password'}
                  className="compare-input"
                  value={slot.value}
                  onChange={(e) => updateValue(slot.id, e.target.value)}
                  placeholder={`Candidate password ${index + 1}`}
                  autoComplete="off"
                  spellCheck={false}
                />
                <button
                  type="button"
                  className="compare-eye"
                  onClick={() => toggleReveal(slot.id)}
                  aria-label={slot.revealed ? 'Hide password' : 'Show password'}
                >
                  {slot.revealed ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>

              <div className="compare-stats">
                <div className="compare-bar-track">
                  <div
                    className="compare-bar-fill"
                    style={{
                      width: `${analysis.length === 0 ? 0 : analysis.score}%`,
                      backgroundColor: TIER_COLORS[analysis.tier],
                    }}
                  />
                </div>
                <div className="compare-meta-line">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <strong style={{ color: 'var(--text)' }}>
                      {analysis.length === 0 ? 'Empty' : analysis.tierLabel}
                    </strong>
                    {isWinner && <span className="winner-tag">Strongest</span>}
                  </span>
                  <span>
                    {analysis.length === 0
                      ? '—'
                      : `${analysis.score}/100 · ${analysis.effectiveEntropyBits} bits · ${offlineFast?.formatted ?? '—'}`}
                  </span>
                </div>
              </div>

              <div>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => removeSlot(slot.id)}
                  disabled={slots.length <= 2}
                  aria-label={`Remove candidate ${index + 1}`}
                  title="Remove slot"
                >
                  <Trash2 size={15} />
                </button>
              </div>
            </div>
          );
        })}
      </div>

      <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-muted)' }}>
        Crack-time values reflect an offline fast-hash attack (10 billion guesses/sec). Values are held strictly in memory and cleared on refresh.
      </p>
    </section>
  );
}
