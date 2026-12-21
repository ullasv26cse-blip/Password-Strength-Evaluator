import { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
  X,
} from 'lucide-react';
import { ComparePanel } from './components/ComparePanel';
import { GeneratorPanel } from './components/GeneratorPanel';
import { Header, type ActiveTab } from './components/Header';
import { PatternBreakdown } from './components/PatternBreakdown';
import { StrengthMeter } from './components/StrengthMeter';
import { checkPasswordBreach, type BreachCheckResult } from './utils/hibpChecker';
import { evaluatePassword, MAX_EVALUATED_LENGTH } from './utils/passwordAnalyzer';
import { generatePassphrase, generateRandomPassword } from './utils/passwordGenerator';

const SAMPLE_PASSWORDS = [
  { label: 'Weak sample', value: 'P@ssw0rd2024' },
  { label: 'Keyboard walk', value: 'qwerty12345!' },
  { label: 'Passphrase', value: 'Lantern-Copper-Drift-Quartz42' },
];

function getInitialTheme(): 'light' | 'dark' {
  if (typeof window === 'undefined') return 'light';
  const stored = window.localStorage.getItem('passscope-theme');
  if (stored === 'light' || stored === 'dark') return stored;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('evaluator');
  const [theme, setTheme] = useState<'light' | 'dark'>(getInitialTheme);
  const [password, setPassword] = useState('');
  const [personalInfo, setPersonalInfo] = useState('');
  const [isRevealed, setIsRevealed] = useState(false);
  const [copied, setCopied] = useState(false);

  // Breach check (opt-in k-anonymity API call)
  const [breachLoading, setBreachLoading] = useState(false);
  const [breachState, setBreachState] = useState<{
    password: string;
    result: BreachCheckResult;
  } | null>(null);
  const breachResult = breachState && breachState.password === password ? breachState.result : null;

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    window.localStorage.setItem('passscope-theme', theme);
  }, [theme]);

  const analysis = useMemo(
    () => evaluatePassword(password, personalInfo),
    [password, personalInfo],
  );

  const handleCopy = async () => {
    if (!password) return;
    try {
      await navigator.clipboard.writeText(password);
      setCopied(true);
      globalThis.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const handleQuickGenerate = () => {
    const next = generateRandomPassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: false,
    });
    setPassword(next);
    setIsRevealed(true);
    setCopied(false);
  };

  const handleQuickPassphrase = () => {
    const next = generatePassphrase({
      wordCount: 4,
      separator: '-',
      capitalize: true,
      includeNumber: true,
    });
    setPassword(next);
    setIsRevealed(true);
    setCopied(false);
  };

  const handleBreachCheck = async () => {
    if (!password || breachLoading) return;
    const checkedPassword = password;
    setBreachLoading(true);
    setBreachState(null);
    const result = await checkPasswordBreach(checkedPassword);
    setBreachState({ password: checkedPassword, result });
    setBreachLoading(false);
  };

  const handleUseFromGenerator = (value: string) => {
    setPassword(value);
    setIsRevealed(true);
    setActiveTab('evaluator');
  };

  const { characterStats: stats } = analysis;
  const maxCharClassCount = Math.max(
    1,
    stats.lowercase,
    stats.uppercase,
    stats.digits,
    stats.symbols,
    stats.spaces + stats.unicode,
  );

  return (
    <div id="top" className="app-shell">
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
      />

      <main className="main-content">
        <div className="page-intro">
          <h1>
            {activeTab === 'evaluator' && 'Evaluate password strength'}
            {activeTab === 'generator' && 'Generate strong credentials'}
            {activeTab === 'compare' && 'Compare password candidates'}
          </h1>
          <p>
            {activeTab === 'evaluator' &&
              'Test how resilient a password is against dictionary lists, keyboard walks, substitutions, and brute-force cracking speeds.'}
            {activeTab === 'generator' &&
              'Create cryptographically random passwords or memorable diceware-style passphrases using your browser’s secure RNG.'}
            {activeTab === 'compare' &&
              'Evaluate multiple options side-by-side to choose the highest-entropy password for your account.'}
          </p>
          <div className="privacy-line">
            <Lock size={13} aria-hidden="true" />
            <span>
              Runs 100% locally in your browser — passwords are never logged, stored, or sent anywhere.
            </span>
          </div>
        </div>

        {activeTab === 'evaluator' && (
          <>
            {/* Hero Input & Strength Meter */}
            <section className="panel panel-hero" aria-label="Password input and strength meter">
              <div className="input-label-row">
                <label htmlFor="password-evaluator-input" className="input-label">
                  Enter a password to evaluate
                </label>
                <div className="quick-actions">
                  <button
                    id="quick-passphrase-btn"
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={handleQuickPassphrase}
                  >
                    Try passphrase
                  </button>
                  <button
                    id="quick-generate-btn"
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleQuickGenerate}
                  >
                    <Sparkles size={14} aria-hidden="true" />
                    <span>Generate strong</span>
                  </button>
                </div>
              </div>

              <div className="password-field-wrap">
                <input
                  id="password-evaluator-input"
                  type={isRevealed ? 'text' : 'password'}
                  className="password-input"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Type or paste a password…"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                />
                <div className="field-actions">
                  <button
                    id="clear-password-btn"
                    type="button"
                    className="field-action-btn"
                    onClick={() => setPassword('')}
                    disabled={!password}
                    aria-label="Clear password"
                    title="Clear"
                  >
                    <X size={16} />
                  </button>
                  <button
                    id="copy-password-btn"
                    type="button"
                    className={`field-action-btn ${copied ? 'is-success' : ''}`}
                    onClick={handleCopy}
                    disabled={!password}
                    aria-label={copied ? 'Copied password' : 'Copy password'}
                    title={copied ? 'Copied' : 'Copy'}
                  >
                    {copied ? <Check size={16} /> : <Copy size={16} />}
                  </button>
                  <button
                    id="toggle-visibility-btn"
                    type="button"
                    className="field-action-btn"
                    onClick={() => setIsRevealed((prev) => !prev)}
                    aria-label={isRevealed ? 'Hide password' : 'Show password'}
                    title={isRevealed ? 'Hide' : 'Show'}
                  >
                    {isRevealed ? <EyeOff size={17} /> : <Eye size={17} />}
                  </button>
                </div>
              </div>

              {analysis.tooLong && (
                <p className="inline-warning" role="alert">
                  <AlertCircle size={14} aria-hidden="true" />
                  <span>
                    Input exceeds {MAX_EVALUATED_LENGTH} characters. Analysis covers the first{' '}
                    {MAX_EVALUATED_LENGTH} characters for responsiveness.
                  </span>
                </p>
              )}

              <div className="sample-row">
                <span className="sample-label">Try an example:</span>
                {SAMPLE_PASSWORDS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    className="sample-chip"
                    onClick={() => {
                      setPassword(sample.value);
                      setIsRevealed(true);
                    }}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>

              <StrengthMeter analysis={analysis} />
            </section>

            {/* Crack-time estimates strip */}
            <section className="crack-grid" aria-label="Estimated time to crack">
              {analysis.crackTimes.map((scenario) => (
                <div key={scenario.id} className="crack-cell">
                  <span className="crack-label">{scenario.label}</span>
                  <span
                    className={`crack-value ${
                      analysis.length === 0 ? '' : `is-${scenario.rating}`
                    }`}
                  >
                    {analysis.length === 0 ? '—' : scenario.formatted}
                  </span>
                  <span className="crack-rate">{scenario.rateLabel}</span>
                </div>
              ))}
            </section>

            {/* Inline Pattern Breakdown */}
            <PatternBreakdown
              password={analysis.password}
              patterns={analysis.patterns}
              isRevealed={isRevealed}
            />

            {/* Two-Column Breakdown */}
            <div className="analysis-grid">
              <div className="stack-col">
                <section className="panel panel-card" aria-labelledby="checklist-heading">
                  <h2 id="checklist-heading" className="panel-title">
                    Security checklist
                  </h2>
                  <p className="panel-subtitle">
                    Core structural criteria for resilient credentials.
                  </p>
                  <ul className="check-list">
                    {analysis.checks.map((item) => (
                      <li
                        key={item.id}
                        className={`check-item ${item.passed ? 'is-pass' : 'is-fail'}`}
                      >
                        <div className="check-left">
                          <span className="check-icon" aria-hidden="true">
                            {item.passed ? <Check size={12} strokeWidth={2.8} /> : <X size={11} />}
                          </span>
                          <span>
                            {item.label}
                            {item.optional && (
                              <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                                {' '}
                                (bonus)
                              </span>
                            )}
                          </span>
                        </div>
                        <span className="check-detail">{item.detail}</span>
                      </li>
                    ))}
                  </ul>
                </section>

                <section className="panel panel-card" aria-labelledby="composition-heading">
                  <h2 id="composition-heading" className="panel-title">
                    Character composition
                  </h2>
                  <p className="panel-subtitle">
                    Distribution across character pools used in entropy estimation.
                  </p>
                  <div className="comp-list">
                    {[
                      { label: 'Lowercase', count: stats.lowercase, cls: 'is-lower' },
                      { label: 'Uppercase', count: stats.uppercase, cls: 'is-upper' },
                      { label: 'Numbers', count: stats.digits, cls: 'is-digit' },
                      { label: 'Symbols', count: stats.symbols, cls: 'is-symbol' },
                      {
                        label: 'Space / Other',
                        count: stats.spaces + stats.unicode,
                        cls: 'is-other',
                      },
                    ].map((row) => (
                      <div key={row.label} className="comp-row">
                        <span className="comp-name">{row.label}</span>
                        <div className="comp-track">
                          <div
                            className={`comp-fill ${row.cls}`}
                            style={{
                              width:
                                stats.length === 0
                                  ? '0%'
                                  : `${(row.count / maxCharClassCount) * 100}%`,
                            }}
                          />
                        </div>
                        <span className="comp-count">{row.count}</span>
                      </div>
                    ))}
                  </div>
                  <div className="comp-stats-footer">
                    <span>
                      Length: <strong>{stats.length}</strong>
                    </span>
                    <span>
                      Unique: <strong>{stats.uniqueCount}</strong>
                    </span>
                    <span>
                      Pool: <strong>{stats.poolSize}</strong>
                    </span>
                  </div>
                </section>
              </div>

              <div className="stack-col">
                <section className="panel panel-card" aria-labelledby="suggestions-heading">
                  <h2 id="suggestions-heading" className="panel-title">
                    Actionable improvements
                  </h2>
                  <p className="panel-subtitle">
                    Prioritized guidance tailored to what you entered.
                  </p>
                  <ul className="suggestion-list">
                    {analysis.suggestions.map((tip, idx) => (
                      <li key={idx} className="suggestion-item">
                        <span className="suggestion-bullet" aria-hidden="true">
                          <Check size={14} strokeWidth={2.4} />
                        </span>
                        <span>{tip}</span>
                      </li>
                    ))}
                  </ul>
                </section>

                <section className="panel panel-card" aria-labelledby="context-heading">
                  <h2 id="context-heading" className="panel-title">
                    <UserCheck size={16} aria-hidden="true" />
                    <span>Personal context check</span>
                  </h2>
                  <p className="panel-subtitle">
                    Optional keywords (name, username, or site) to catch easy targeted guesses.
                  </p>
                  <input
                    id="personal-info-input"
                    type="text"
                    className="text-input"
                    value={personalInfo}
                    onChange={(e) => setPersonalInfo(e.target.value)}
                    placeholder="e.g., alex, acme, chennai"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </section>

                <section className="panel panel-card" aria-labelledby="breach-heading">
                  <h2 id="breach-heading" className="panel-title">
                    <ShieldAlert size={16} aria-hidden="true" />
                    <span>Known breach lookup</span>
                  </h2>
                  <p className="panel-subtitle">
                    Optional k-anonymity check via Have I Been Pwned. Only the first 5 characters of
                    the SHA-1 hash leave your browser.
                  </p>
                  <button
                    id="check-breach-btn"
                    type="button"
                    className="btn btn-secondary"
                    style={{ width: '100%' }}
                    onClick={handleBreachCheck}
                    disabled={!password || breachLoading}
                  >
                    {breachLoading ? (
                      <>
                        <Loader2 size={15} className="spin" aria-hidden="true" />
                        <span>Checking hash prefix…</span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck size={15} aria-hidden="true" />
                        <span>Check public breaches</span>
                      </>
                    )}
                  </button>

                  {breachResult && (
                    <div
                      id="breach-result-banner"
                      className={`hibp-result status-${breachResult.status}`}
                      role="status"
                    >
                      {breachResult.status === 'safe' ? (
                        <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                      ) : breachResult.status === 'pwned' ? (
                        <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                      ) : (
                        <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                      )}
                      <div>
                        <span>{breachResult.message}</span>
                        {breachResult.prefix && (
                          <span className="hibp-prefix">
                            Queried SHA-1 prefix: {breachResult.prefix}***
                          </span>
                        )}
                      </div>
                    </div>
                  )}
                </section>
              </div>
            </div>
          </>
        )}

        {activeTab === 'generator' && (
          <GeneratorPanel onUsePassword={handleUseFromGenerator} />
        )}

        {activeTab === 'compare' && <ComparePanel />}
      </main>

      <footer className="site-footer">
        <div className="footer-inner">
          <span>
            <strong>PassScope</strong> — Local, privacy-first password strength evaluator.
          </span>
          <span>
            Entropy and crack-time figures are estimates for educational use.{' '}
            <a
              href="https://haveibeenpwned.com/API/v3#PwnedPasswords"
              target="_blank"
              rel="noreferrer"
            >
              k-Anonymity spec
            </a>
          </span>
        </div>
      </footer>
    </div>
  );
}

export default App;
