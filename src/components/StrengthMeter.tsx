import type { PasswordAnalysis } from '../utils/passwordAnalyzer';

interface StrengthMeterProps {
  analysis: PasswordAnalysis;
}

const SEGMENT_THRESHOLDS = [
  { min: 0, max: 20 },
  { min: 20, max: 40 },
  { min: 40, max: 62 },
  { min: 62, max: 82 },
  { min: 82, max: 100 },
];

export function StrengthMeter({ analysis }: StrengthMeterProps) {
  const { score, tier, tierLabel, tierSummary, effectiveEntropyBits } = analysis;

  return (
    <div className={`meter-block tier-${tier}`} role="status" aria-live="polite">
      <div className="meter-segments" aria-hidden="true">
        {SEGMENT_THRESHOLDS.map((seg, idx) => {
          const fillPct =
            tier === 'empty'
              ? 0
              : Math.max(0, Math.min(100, ((score - seg.min) / (seg.max - seg.min)) * 100));
          return (
            <div key={idx} className="meter-segment">
              <div
                className="meter-segment-fill"
                style={{
                  width: `${fillPct}%`,
                  backgroundColor: 'var(--tier-color)',
                }}
              />
            </div>
          );
        })}
      </div>

      <div className="meter-meta">
        <div>
          <div className="tier-row">
            <span className="tier-badge">{tierLabel}</span>
          </div>
          <p className="tier-summary">{tierSummary}</p>
        </div>

        <div className="meter-numbers">
          <div className="metric-inline">
            <span className="metric-inline-value">
              {tier === 'empty' ? '—' : `${score}`}
              {tier !== 'empty' && (
                <span style={{ fontSize: '0.8rem', fontWeight: 400, color: 'var(--text-muted)' }}>
                  /100
                </span>
              )}
            </span>
            <span className="metric-inline-label">Strength score</span>
          </div>

          <div className="metric-inline">
            <span className="metric-inline-value">
              {tier === 'empty' ? '—' : `${effectiveEntropyBits}`}
              {tier !== 'empty' && (
                <span style={{ fontSize: '0.8rem', fontWeight: 400, color: 'var(--text-muted)' }}>
                  {' '}
                  bits
                </span>
              )}
            </span>
            <span className="metric-inline-label">Effective entropy</span>
          </div>
        </div>
      </div>
    </div>
  );
}
