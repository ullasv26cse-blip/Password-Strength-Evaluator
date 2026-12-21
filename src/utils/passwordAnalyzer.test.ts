import { describe, expect, it } from 'vitest';
import { evaluatePassword, formatDuration } from './passwordAnalyzer';
import { generatePassphrase, generateRandomPassword } from './passwordGenerator';

describe('evaluatePassword', () => {
  it('returns empty state for empty input', () => {
    const res = evaluatePassword('');
    expect(res.tier).toBe('empty');
    expect(res.score).toBe(0);
    expect(res.length).toBe(0);
  });

  it('flags common breached passwords as very weak', () => {
    const res = evaluatePassword('password123');
    expect(res.tier).toBe('very_weak');
    expect(res.score).toBeLessThan(20);
    expect(res.patterns.some((p) => p.kind === 'common_password')).toBe(true);
  });

  it('detects leetspeak substitution of common passwords', () => {
    const exact = evaluatePassword('P@ssw0rd');
    expect(exact.score).toBeLessThan(20);
    expect(exact.patterns.some((p) => p.kind === 'common_password')).toBe(true);

    const leet = evaluatePassword('W3lc0m3!');
    expect(leet.score).toBeLessThan(35);
    expect(leet.patterns.some((p) => p.kind === 'leetspeak')).toBe(true);
  });

  it('detects keyboard walks, sequences, repeats, and years', () => {
    const walk = evaluatePassword('xxqwertyui9!');
    expect(walk.patterns.some((p) => p.kind === 'keyboard_walk')).toBe(true);

    const seq = evaluatePassword('ab123456zz');
    expect(seq.patterns.some((p) => p.kind === 'sequence')).toBe(true);

    const rep = evaluatePassword('Tr0ub!aaaa#Z');
    expect(rep.patterns.some((p) => p.kind === 'repeat')).toBe(true);

    const yr = evaluatePassword('Crimson#Sky2024');
    expect(yr.patterns.some((p) => p.kind === 'date_year')).toBe(true);
  });

  it('flags personal info overlaps', () => {
    const res = evaluatePassword('Ullas@9921!x', 'ullas');
    expect(res.patterns.some((p) => p.kind === 'personal_info')).toBe(true);
    expect(res.checks.find((c) => c.id === 'personal')?.passed).toBe(false);
  });

  it('rates long random passwords as very strong', () => {
    const res = evaluatePassword('k9#T!mP2$vL8@qR4%wX7^z');
    expect(res.tier).toBe('very_strong');
    expect(res.score).toBeGreaterThanOrEqual(82);
    expect(res.effectiveEntropyBits).toBeGreaterThan(80);
  });

  it('caps evaluation length cleanly at MAX_EVALUATED_LENGTH', () => {
    const res = evaluatePassword('A'.repeat(300));
    expect(res.tooLong).toBe(true);
    expect(res.length).toBe(256);
  });
});

describe('formatDuration', () => {
  it('formats durations across scales', () => {
    expect(formatDuration(0.0001)).toContain('Instant');
    expect(formatDuration(45)).toBe('45 seconds');
    expect(formatDuration(3600 * 5)).toBe('5 hours');
    expect(formatDuration(86400 * 365.25 * 500)).toBe('500 years');
  });
});

describe('passwordGenerator', () => {
  it('generates random passwords respecting length and character sets', () => {
    const pwd = generateRandomPassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(pwd).toHaveLength(20);
    expect(/[A-Z]/.test(pwd)).toBe(true);
    expect(/[a-z]/.test(pwd)).toBe(true);
    expect(/[0-9]/.test(pwd)).toBe(true);
    expect(/[0Oo1lI|]/.test(pwd)).toBe(false);
  });

  it('generates passphrases with requested word count and separator', () => {
    const phrase = generatePassphrase({
      wordCount: 5,
      separator: '-',
      capitalize: true,
      includeNumber: true,
    });
    const parts = phrase.split('-');
    expect(parts).toHaveLength(5);
    expect(/\d{2}/.test(phrase)).toBe(true);
  });
});
