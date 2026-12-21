import { useMemo, useState } from 'react';
import { ArrowRight, Check, Copy, RefreshCw } from 'lucide-react';
import { evaluatePassword } from '../utils/passwordAnalyzer';
import {
  generatePassphrase,
  generateRandomPassword,
  type PassphraseOptions,
  type RandomPasswordOptions,
} from '../utils/passwordGenerator';
import { StrengthMeter } from './StrengthMeter';

interface GeneratorPanelProps {
  onUsePassword: (password: string) => void;
}

type GeneratorMode = 'random' | 'passphrase';

const SEPARATORS: Array<{ value: PassphraseOptions['separator']; label: string }> = [
  { value: '-', label: 'Hyphen ( - )' },
  { value: '.', label: 'Period ( . )' },
  { value: '_', label: 'Underscore ( _ )' },
  { value: ' ', label: 'Space' },
];

const INITIAL_RANDOM_OPTS: RandomPasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};

const INITIAL_PHRASE_OPTS: PassphraseOptions = {
  wordCount: 5,
  separator: '-',
  capitalize: true,
  includeNumber: true,
};

export function GeneratorPanel({ onUsePassword }: GeneratorPanelProps) {
  const [mode, setMode] = useState<GeneratorMode>('random');
  const [randomOpts, setRandomOpts] = useState<RandomPasswordOptions>(INITIAL_RANDOM_OPTS);
  const [phraseOpts, setPhraseOpts] = useState<PassphraseOptions>(INITIAL_PHRASE_OPTS);
  const [generated, setGenerated] = useState<string>(() =>
    generateRandomPassword(INITIAL_RANDOM_OPTS),
  );
  const [copied, setCopied] = useState(false);

  const regenerate = (
    nextMode: GeneratorMode = mode,
    nextRandom: RandomPasswordOptions = randomOpts,
    nextPhrase: PassphraseOptions = phraseOpts,
  ) => {
    const value =
      nextMode === 'random'
        ? generateRandomPassword(nextRandom)
        : generatePassphrase(nextPhrase);
    setGenerated(value);
    setCopied(false);
  };

  const analysis = useMemo(() => evaluatePassword(generated), [generated]);

  const handleCopy = async () => {
    if (!generated) return;
    try {
      await navigator.clipboard.writeText(generated);
      setCopied(true);
      globalThis.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API can fail on restricted origins; ignore silently
    }
  };

  const updateRandomOpts = (next: RandomPasswordOptions) => {
    setRandomOpts(next);
    regenerate('random', next, phraseOpts);
  };

  const updatePhraseOpts = (next: PassphraseOptions) => {
    setPhraseOpts(next);
    regenerate('passphrase', randomOpts, next);
  };

  const toggleRandomFlag = (key: keyof Omit<RandomPasswordOptions, 'length'>) => {
    const next = { ...randomOpts, [key]: !randomOpts[key] };
    // Ensure at least one character set stays active
    if (!next.uppercase && !next.lowercase && !next.digits && !next.symbols) {
      return;
    }
    updateRandomOpts(next);
  };

  const switchMode = (nextMode: GeneratorMode) => {
    setMode(nextMode);
    regenerate(nextMode, randomOpts, phraseOpts);
  };

  return (
    <section className="panel panel-hero" aria-labelledby="generator-heading">
      <div className="gen-mode-switch" role="tablist" aria-label="Generator mode">
        <button
          id="gen-mode-random"
          type="button"
          role="tab"
          aria-selected={mode === 'random'}
          className={`gen-mode-btn ${mode === 'random' ? 'is-active' : ''}`}
          onClick={() => switchMode('random')}
        >
          Random Password
        </button>
        <button
          id="gen-mode-passphrase"
          type="button"
          role="tab"
          aria-selected={mode === 'passphrase'}
          className={`gen-mode-btn ${mode === 'passphrase' ? 'is-active' : ''}`}
          onClick={() => switchMode('passphrase')}
        >
          Memorable Passphrase
        </button>
      </div>

      <h2 id="generator-heading" className="panel-title" style={{ marginBottom: 12 }}>
        {mode === 'random' ? 'Cryptographically random password' : 'Diceware-style passphrase'}
      </h2>

      <div className="gen-output-box">
        <div id="generated-output" className="gen-output-text">
          {generated}
        </div>
        <div className="gen-output-actions">
          <button
            id="gen-refresh-btn"
            type="button"
            className="icon-btn"
            onClick={() => regenerate()}
            aria-label="Generate new password"
            title="Regenerate"
          >
            <RefreshCw size={16} />
          </button>
          <button
            id="gen-copy-btn"
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={handleCopy}
          >
            {copied ? <Check size={15} color="var(--tier-very-strong)" /> : <Copy size={15} />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <div style={{ marginBottom: 22 }}>
        {mode === 'random' ? (
          <>
            <div className="control-group">
              <div className="control-header">
                <label htmlFor="gen-length-slider">Length</label>
                <span className="control-value">{randomOpts.length} characters</span>
              </div>
              <input
                id="gen-length-slider"
                className="range-input"
                type="range"
                min={8}
                max={64}
                value={randomOpts.length}
                onChange={(e) =>
                  updateRandomOpts({ ...randomOpts, length: Number(e.target.value) })
                }
              />
            </div>

            <div className="toggle-grid">
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={randomOpts.uppercase}
                  onChange={() => toggleRandomFlag('uppercase')}
                />
                <span>Uppercase (A–Z)</span>
              </label>
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={randomOpts.lowercase}
                  onChange={() => toggleRandomFlag('lowercase')}
                />
                <span>Lowercase (a–z)</span>
              </label>
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={randomOpts.digits}
                  onChange={() => toggleRandomFlag('digits')}
                />
                <span>Numbers (0–9)</span>
              </label>
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={randomOpts.symbols}
                  onChange={() => toggleRandomFlag('symbols')}
                />
                <span>Symbols (!@#$...)</span>
              </label>
              <label className="toggle-option" style={{ gridColumn: '1 / -1' }}>
                <input
                  type="checkbox"
                  checked={randomOpts.excludeAmbiguous}
                  onChange={() =>
                    updateRandomOpts({
                      ...randomOpts,
                      excludeAmbiguous: !randomOpts.excludeAmbiguous,
                    })
                  }
                />
                <span>Exclude ambiguous characters (0, O, 1, l, I, |)</span>
              </label>
            </div>
          </>
        ) : (
          <>
            <div className="control-group">
              <div className="control-header">
                <label htmlFor="gen-words-slider">Word count</label>
                <span className="control-value">{phraseOpts.wordCount} words</span>
              </div>
              <input
                id="gen-words-slider"
                className="range-input"
                type="range"
                min={3}
                max={8}
                value={phraseOpts.wordCount}
                onChange={(e) =>
                  updatePhraseOpts({ ...phraseOpts, wordCount: Number(e.target.value) })
                }
              />
            </div>

            <div className="control-group">
              <div className="control-header">
                <span>Separator</span>
              </div>
              <div className="separator-row">
                {SEPARATORS.map((sep) => (
                  <button
                    key={sep.value}
                    type="button"
                    className={`sep-btn ${phraseOpts.separator === sep.value ? 'is-active' : ''}`}
                    onClick={() => updatePhraseOpts({ ...phraseOpts, separator: sep.value })}
                  >
                    {sep.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="toggle-grid">
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={phraseOpts.capitalize}
                  onChange={() =>
                    updatePhraseOpts({ ...phraseOpts, capitalize: !phraseOpts.capitalize })
                  }
                />
                <span>Capitalize words</span>
              </label>
              <label className="toggle-option">
                <input
                  type="checkbox"
                  checked={phraseOpts.includeNumber}
                  onChange={() =>
                    updatePhraseOpts({ ...phraseOpts, includeNumber: !phraseOpts.includeNumber })
                  }
                />
                <span>Include a 2-digit number</span>
              </label>
            </div>
          </>
        )}
      </div>

      <StrengthMeter analysis={analysis} />

      <div className="gen-footer-actions" style={{ marginTop: 20 }}>
        <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Generated using browser <code>crypto.getRandomValues()</code> with rejection sampling.
        </span>
        <button
          id="gen-use-btn"
          type="button"
          className="btn btn-primary"
          onClick={() => onUsePassword(generated)}
        >
          <span>Inspect in Evaluator</span>
          <ArrowRight size={15} />
        </button>
      </div>
    </section>
  );
}
