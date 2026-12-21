import type { ReactNode } from 'react';
import { AlertTriangle } from 'lucide-react';
import type { DetectedPattern } from '../utils/passwordAnalyzer';

interface PatternBreakdownProps {
  password: string;
  patterns: DetectedPattern[];
  isRevealed: boolean;
}

const SEVERITY_RANK = { high: 3, medium: 2, low: 1 };

function buildHighlightedNodes(password: string, patterns: DetectedPattern[]): ReactNode[] {
  if (patterns.length === 0) return [password];

  // Pick non-overlapping highest-severity spans for clean inline highlighting
  const sorted = [...patterns].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.end - b.start - (a.end - a.start) ||
      a.start - b.start,
  );

  const chosen: DetectedPattern[] = [];
  for (const p of sorted) {
    if (!chosen.some((c) => p.start < c.end && p.end > c.start)) {
      chosen.push(p);
    }
  }
  chosen.sort((a, b) => a.start - b.start);

  const nodes: ReactNode[] = [];
  let cursor = 0;
  for (const p of chosen) {
    if (p.start > cursor) {
      nodes.push(<span key={`plain-${cursor}`}>{password.slice(cursor, p.start)}</span>);
    }
    nodes.push(
      <mark
        key={`mark-${p.id}`}
        className={`anatomy-mark sev-${p.severity}`}
        title={`${p.label}: ${p.description}`}
      >
        {password.slice(p.start, p.end)}
      </mark>,
    );
    cursor = p.end;
  }
  if (cursor < password.length) {
    nodes.push(<span key={`tail-${cursor}`}>{password.slice(cursor)}</span>);
  }
  return nodes;
}

export function PatternBreakdown({ password, patterns, isRevealed }: PatternBreakdownProps) {
  if (patterns.length === 0) return null;

  return (
    <section className="panel panel-card pattern-panel" aria-labelledby="patterns-heading">
      <h2 id="patterns-heading" className="panel-title">
        <AlertTriangle size={16} color="var(--tier-weak)" aria-hidden="true" />
        <span>Detected weak patterns ({patterns.length})</span>
      </h2>
      <p className="panel-subtitle">
        {isRevealed
          ? 'Highlighted segments reduce effective entropy because attackers test them early.'
          : 'Reveal the password above to inspect exact highlighted segments inline.'}
      </p>

      {isRevealed && (
        <div className="anatomy-strip" aria-label="Password pattern highlights">
          {buildHighlightedNodes(password, patterns)}
        </div>
      )}

      <ul className="pattern-list">
        {patterns.map((pattern) => (
          <li key={pattern.id} className="pattern-item">
            <span className={`pattern-dot sev-${pattern.severity}`} aria-hidden="true" />
            <div>
              <div className="pattern-head">
                <span className="pattern-name">{pattern.label}</span>
                {isRevealed && (
                  <code
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.78rem',
                      padding: '1px 6px',
                      borderRadius: 4,
                      background: 'var(--surface)',
                      border: '1px solid var(--border)',
                    }}
                  >
                    {pattern.token}
                  </code>
                )}
                <span className="pattern-penalty">−{Math.round(pattern.penaltyBits)} bits</span>
              </div>
              <p className="pattern-desc">
                {isRevealed
                  ? pattern.description
                  : pattern.description.replaceAll(`"${pattern.token}"`, 'this segment')}
              </p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
