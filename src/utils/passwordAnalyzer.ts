import { COMMON_PASSWORDS } from '../data/commonPasswords';

export type StrengthTier = 'empty' | 'very_weak' | 'weak' | 'fair' | 'strong' | 'very_strong';

export type PatternKind =
  | 'common_password'
  | 'dictionary_word'
  | 'leetspeak'
  | 'keyboard_walk'
  | 'sequence'
  | 'repeat'
  | 'date_year'
  | 'personal_info';

export interface DetectedPattern {
  id: string;
  kind: PatternKind;
  token: string;
  start: number;
  end: number;
  label: string;
  description: string;
  severity: 'high' | 'medium' | 'low';
  penaltyBits: number;
}

export interface CharacterStats {
  length: number;
  uniqueCount: number;
  uniqueRatio: number;
  lowercase: number;
  uppercase: number;
  digits: number;
  symbols: number;
  spaces: number;
  unicode: number;
  poolSize: number;
}

export interface RequirementCheck {
  id: string;
  label: string;
  detail: string;
  passed: boolean;
  optional?: boolean;
}

export interface CrackTimeScenario {
  id: string;
  label: string;
  rateLabel: string;
  guessesPerSecond: number;
  seconds: number;
  formatted: string;
  rating: 'critical' | 'weak' | 'moderate' | 'strong' | 'excellent';
}

export interface PasswordAnalysis {
  password: string;
  length: number;
  tooLong: boolean;
  score: number; // 0 to 100
  tier: StrengthTier;
  tierLabel: string;
  tierSummary: string;
  rawEntropyBits: number;
  shannonEntropyBits: number;
  effectiveEntropyBits: number;
  characterStats: CharacterStats;
  patterns: DetectedPattern[];
  checks: RequirementCheck[];
  crackTimes: CrackTimeScenario[];
  suggestions: string[];
}

export const MAX_EVALUATED_LENGTH = 256;

const KEYBOARD_ROWS = [
  '1234567890-=',
  'qwertyuiop[]\\',
  "asdfghjkl;'",
  'zxcvbnm,./',
  '!@#$%^&*()_+',
  '147258369',
  '7894561230',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/',
];

const LEET_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '!': 'i',
  '3': 'e',
  '4': 'a',
  '@': 'a',
  '5': 's',
  '$': 's',
  '7': 't',
  '8': 'b',
  '9': 'g',
  '2': 'z',
  '+': 't',
};

function normalizeLeet(input: string): string {
  return input
    .toLowerCase()
    .split('')
    .map((ch) => LEET_MAP[ch] ?? ch)
    .join('');
}

function hasLeetSubstitution(original: string): boolean {
  const lower = original.toLowerCase();
  for (let i = 0; i < lower.length; i += 1) {
    if (LEET_MAP[lower[i]]) {
      return true;
    }
  }
  return false;
}

function computeCharacterStats(password: string): CharacterStats {
  let lowercase = 0;
  let uppercase = 0;
  let digits = 0;
  let symbols = 0;
  let spaces = 0;
  let unicode = 0;
  const unique = new Set<string>();

  for (const ch of password) {
    unique.add(ch);
    const code = ch.codePointAt(0) ?? 0;
    if (ch >= 'a' && ch <= 'z') {
      lowercase += 1;
    } else if (ch >= 'A' && ch <= 'Z') {
      uppercase += 1;
    } else if (ch >= '0' && ch <= '9') {
      digits += 1;
    } else if (ch === ' ' || ch === '\t') {
      spaces += 1;
    } else if (code > 127) {
      unicode += 1;
    } else {
      symbols += 1;
    }
  }

  let poolSize = 0;
  if (lowercase > 0) poolSize += 26;
  if (uppercase > 0) poolSize += 26;
  if (digits > 0) poolSize += 10;
  if (symbols > 0) poolSize += 32;
  if (spaces > 0) poolSize += 1;
  if (unicode > 0) poolSize += 100;

  const length = Array.from(password).length;
  const uniqueCount = unique.size;

  return {
    length,
    uniqueCount,
    uniqueRatio: length > 0 ? uniqueCount / length : 0,
    lowercase,
    uppercase,
    digits,
    symbols,
    spaces,
    unicode,
    poolSize,
  };
}

function computeShannonEntropy(password: string): number {
  const chars = Array.from(password);
  if (chars.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of chars) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let bitsPerChar = 0;
  for (const count of freq.values()) {
    const p = count / chars.length;
    bitsPerChar -= p * Math.log2(p);
  }
  return bitsPerChar * chars.length;
}

function addPattern(
  list: DetectedPattern[],
  pattern: Omit<DetectedPattern, 'id'>,
): void {
  // Skip exact duplicates or strictly subsumed lower-penalty spans of the same kind
  const exists = list.some(
    (p) =>
      p.start <= pattern.start &&
      p.end >= pattern.end &&
      (p.kind === pattern.kind || p.severity === 'high'),
  );
  if (exists) return;

  list.push({
    ...pattern,
    id: `${pattern.kind}-${pattern.start}-${pattern.end}`,
  });
}

function detectCommonAndLeet(password: string, out: DetectedPattern[]): void {
  const lower = password.toLowerCase();
  const normalized = normalizeLeet(password);

  if (COMMON_PASSWORDS.has(lower)) {
    addPattern(out, {
      kind: 'common_password',
      token: password,
      start: 0,
      end: password.length,
      label: 'Common password',
      description: 'Appears in widely circulated breach lists and is tried first by attackers.',
      severity: 'high',
      penaltyBits: Math.max(24, password.length * 4.5),
    });
    return;
  }

  if (COMMON_PASSWORDS.has(normalized) && hasLeetSubstitution(password)) {
    addPattern(out, {
      kind: 'leetspeak',
      token: password,
      start: 0,
      end: password.length,
      label: 'Predictable substitution',
      description: 'Simple character swaps (like @ for a or 0 for o) are trivial for cracking rules.',
      severity: 'high',
      penaltyBits: Math.max(22, password.length * 4),
    });
    return;
  }

  // Scan substrings of length >= 5 for embedded common words
  const minWordLen = 5;
  const maxWordLen = Math.min(password.length, 16);
  const foundRanges: Array<[number, number]> = [];

  for (let len = maxWordLen; len >= minWordLen; len -= 1) {
    for (let i = 0; i <= password.length - len; i += 1) {
      const end = i + len;
      if (foundRanges.some(([s, e]) => i >= s && end <= e)) continue;

      const sub = password.slice(i, end);
      const subLower = sub.toLowerCase();
      const subNorm = normalizeLeet(sub);

      if (COMMON_PASSWORDS.has(subLower)) {
        foundRanges.push([i, end]);
        addPattern(out, {
          kind: 'dictionary_word',
          token: sub,
          start: i,
          end,
          label: 'Common word',
          description: `"${sub}" is a widely guessed word that lowers resistance to dictionary attacks.`,
          severity: 'medium',
          penaltyBits: Math.min(26, len * 2.6),
        });
      } else if (COMMON_PASSWORDS.has(subNorm) && hasLeetSubstitution(sub)) {
        foundRanges.push([i, end]);
        addPattern(out, {
          kind: 'leetspeak',
          token: sub,
          start: i,
          end,
          label: 'Leetspeak word',
          description: `"${sub}" maps directly to a common word ("${subNorm}") under standard substitution rules.`,
          severity: 'medium',
          penaltyBits: Math.min(24, len * 2.4),
        });
      }
    }
  }
}

function detectRepeats(password: string, out: DetectedPattern[]): void {
  // Single repeated character runs of length >= 3 (e.g., "aaa", "1111")
  const charRepeat = /(.)\1{2,}/g;
  let match: RegExpExecArray | null;
  while ((match = charRepeat.exec(password)) !== null) {
    const token = match[0];
    addPattern(out, {
      kind: 'repeat',
      token,
      start: match.index,
      end: match.index + token.length,
      label: 'Repeated character',
      description: `Repeating "${token[0]}" adds very little entropy.`,
      severity: token.length >= 4 ? 'high' : 'medium',
      penaltyBits: token.length * 2.8,
    });
  }

  // Repeated chunks (e.g., "abcabc", "1212")
  const chunkRepeat = /(.{2,6})\1+/g;
  while ((match = chunkRepeat.exec(password)) !== null) {
    const token = match[0];
    // Skip if already covered entirely by a single-char repeat
    const isSingleChar = new Set(token).size === 1;
    if (isSingleChar) continue;
    addPattern(out, {
      kind: 'repeat',
      token,
      start: match.index,
      end: match.index + token.length,
      label: 'Repeated pattern',
      description: `"${match[1]}" repeats back-to-back, making the rest predictable.`,
      severity: 'medium',
      penaltyBits: Math.max(8, (token.length - match[1].length) * 3.2),
    });
  }
}

function detectSequences(password: string, out: DetectedPattern[]): void {
  if (password.length < 3) return;
  let i = 0;

  while (i < password.length - 2) {
    const c0 = password.charCodeAt(i);
    const c1 = password.charCodeAt(i + 1);
    const diff = c1 - c0;

    const isAlphaNum = (code: number) =>
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122);

    if (
      (diff === 1 || diff === -1) &&
      isAlphaNum(c0) &&
      isAlphaNum(c1) &&
      Math.abs(password.toLowerCase().charCodeAt(i + 1) - password.toLowerCase().charCodeAt(i)) === 1
    ) {
      let j = i + 2;
      while (j < password.length) {
        const prev = password.toLowerCase().charCodeAt(j - 1);
        const curr = password.toLowerCase().charCodeAt(j);
        const sameGroup =
          (prev >= 48 && prev <= 57 && curr >= 48 && curr <= 57) ||
          (prev >= 97 && prev <= 122 && curr >= 97 && curr <= 122);
        if (sameGroup && curr - prev === diff) {
          j += 1;
        } else {
          break;
        }
      }
      const len = j - i;
      if (len >= 3) {
        const token = password.slice(i, j);
        addPattern(out, {
          kind: 'sequence',
          token,
          start: i,
          end: j,
          label: diff === 1 ? 'Ascending sequence' : 'Descending sequence',
          description: `"${token}" follows a predictable character order.`,
          severity: len >= 4 ? 'high' : 'medium',
          penaltyBits: len * 2.5,
        });
        i = j;
        continue;
      }
    }
    i += 1;
  }
}

function detectKeyboardWalks(password: string, out: DetectedPattern[]): void {
  const lower = password.toLowerCase();
  const found: Array<[number, number]> = [];

  for (let len = Math.min(password.length, 10); len >= 4; len -= 1) {
    for (let i = 0; i <= lower.length - len; i += 1) {
      const end = i + len;
      if (found.some(([s, e]) => i >= s && end <= e)) continue;

      const slice = lower.slice(i, end);
      const revSlice = slice.split('').reverse().join('');
      const isWalk = KEYBOARD_ROWS.some((row) => row.includes(slice) || row.includes(revSlice));

      if (isWalk) {
        found.push([i, end]);
        addPattern(out, {
          kind: 'keyboard_walk',
          token: password.slice(i, end),
          start: i,
          end,
          label: 'Keyboard walk',
          description: `"${password.slice(i, end)}" follows adjacent keys on a standard keyboard.`,
          severity: len >= 5 ? 'high' : 'medium',
          penaltyBits: len * 2.8,
        });
      }
    }
  }
}

function detectDatesAndYears(password: string, out: DetectedPattern[]): void {
  // 4-digit years between 1940 and 2039
  const yearRegex = /(?:19[4-9]\d|20[0-3]\d)/g;
  let match: RegExpExecArray | null;
  while ((match = yearRegex.exec(password)) !== null) {
    addPattern(out, {
      kind: 'date_year',
      token: match[0],
      start: match.index,
      end: match.index + match[0].length,
      label: 'Year pattern',
      description: `Years like "${match[0]}" are easy to append in brute-force rule sets.`,
      severity: 'low',
      penaltyBits: 7.5,
    });
  }

  // Date-like separators e.g. 12/04, 01-01-99
  const dateRegex = /\b(?:0?[1-9]|1[0-2])[/\-_.](?:0?[1-9]|[12]\d|3[01])(?:[/\-_.](?:19\d\d|20\d\d|\d\d))?\b/g;
  while ((match = dateRegex.exec(password)) !== null) {
    addPattern(out, {
      kind: 'date_year',
      token: match[0],
      start: match.index,
      end: match.index + match[0].length,
      label: 'Date pattern',
      description: `"${match[0]}" resembles a calendar date.`,
      severity: 'medium',
      penaltyBits: 11,
    });
  }
}

function detectPersonalInfo(
  password: string,
  personalTerms: string[],
  out: DetectedPattern[],
): void {
  const lower = password.toLowerCase();
  const normalized = normalizeLeet(password);

  const cleaned = personalTerms
    .flatMap((term) => term.split(/[\s,;@._-]+/))
    .map((term) => term.trim().toLowerCase())
    .filter((term) => term.length >= 3);

  const uniqueTerms = Array.from(new Set(cleaned));

  for (const term of uniqueTerms) {
    let idx = lower.indexOf(term);
    if (idx === -1) {
      idx = normalized.indexOf(term);
    }
    if (idx !== -1) {
      const token = password.slice(idx, idx + term.length);
      addPattern(out, {
        kind: 'personal_info',
        token,
        start: idx,
        end: idx + term.length,
        label: 'Personal context match',
        description: `Matches "${term}" from the personal info you entered—targeted attacks try these first.`,
        severity: 'high',
        penaltyBits: 18,
      });
    }
  }
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Instant';
  if (seconds < 0.001) return 'Instant (<1 ms)';
  if (seconds < 1) return '< 1 second';
  if (seconds < 60) {
    const s = Math.round(seconds);
    return `${s} ${s === 1 ? 'second' : 'seconds'}`;
  }
  const minutes = seconds / 60;
  if (minutes < 60) {
    const m = Math.round(minutes);
    return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
  }
  const hours = minutes / 60;
  if (hours < 24) {
    const h = Math.round(hours);
    return `${h} ${h === 1 ? 'hour' : 'hours'}`;
  }
  const days = hours / 24;
  if (days < 30) {
    const d = Math.round(days);
    return `${d} ${d === 1 ? 'day' : 'days'}`;
  }
  const months = days / 30.44;
  if (months < 12) {
    const m = Math.round(months);
    return `${m} ${m === 1 ? 'month' : 'months'}`;
  }
  const years = days / 365.25;
  if (years < 1_000) {
    const y = Math.round(years);
    return `${y.toLocaleString()} ${y === 1 ? 'year' : 'years'}`;
  }
  if (years < 1_000_000) {
    return `${(years / 1_000).toFixed(years < 10_000 ? 1 : 0)}K years`;
  }
  if (years < 1_000_000_000) {
    return `${(years / 1_000_000).toFixed(years < 10_000_000 ? 1 : 0)}M years`;
  }
  if (years < 1_000_000_000_000) {
    return `${(years / 1_000_000_000).toFixed(1)}B years`;
  }
  return '>1T years';
}

function rateDuration(seconds: number): CrackTimeScenario['rating'] {
  if (seconds < 60) return 'critical';
  if (seconds < 86_400) return 'weak';
  if (seconds < 86_400 * 180) return 'moderate';
  if (seconds < 86_400 * 365.25 * 50) return 'strong';
  return 'excellent';
}

function buildCrackTimes(effectiveEntropyBits: number): CrackTimeScenario[] {
  // Average brute-force search finds the password halfway through the keyspace: 2^(bits - 1)
  const expectedGuesses =
    effectiveEntropyBits <= 1 ? 1 : Math.pow(2, Math.min(effectiveEntropyBits - 1, 140));

  const scenarios: Array<{
    id: string;
    label: string;
    rateLabel: string;
    guessesPerSecond: number;
  }> = [
    {
      id: 'online_throttled',
      label: 'Online (rate-limited)',
      rateLabel: '100 guesses / hr',
      guessesPerSecond: 100 / 3600,
    },
    {
      id: 'online_fast',
      label: 'Online (no throttle)',
      rateLabel: '10 guesses / sec',
      guessesPerSecond: 10,
    },
    {
      id: 'offline_slow',
      label: 'Offline (Argon2 / bcrypt)',
      rateLabel: '10K guesses / sec',
      guessesPerSecond: 1e4,
    },
    {
      id: 'offline_fast',
      label: 'Offline (MD5 / SHA-256 rig)',
      rateLabel: '10B guesses / sec',
      guessesPerSecond: 1e10,
    },
  ];

  return scenarios.map((scenario) => {
    const seconds = expectedGuesses / scenario.guessesPerSecond;
    return {
      ...scenario,
      seconds,
      formatted: formatDuration(seconds),
      rating: rateDuration(seconds),
    };
  });
}

function buildTierInfo(score: number): {
  tier: StrengthTier;
  tierLabel: string;
  tierSummary: string;
} {
  if (score < 20) {
    return {
      tier: 'very_weak',
      tierLabel: 'Very Weak',
      tierSummary: 'Trivially guessable. Avoid using this on any real account.',
    };
  }
  if (score < 40) {
    return {
      tier: 'weak',
      tierLabel: 'Weak',
      tierSummary: 'Vulnerable to automated dictionary or rule-based cracking.',
    };
  }
  if (score < 62) {
    return {
      tier: 'fair',
      tierLabel: 'Fair',
      tierSummary: 'Decent baseline, though stronger length or fewer patterns would help.',
    };
  }
  if (score < 82) {
    return {
      tier: 'strong',
      tierLabel: 'Strong',
      tierSummary: 'Solid resistance against modern offline cracking rigs.',
    };
  }
  return {
    tier: 'very_strong',
    tierLabel: 'Very Strong',
    tierSummary: 'High entropy and no obvious patterns—built for long-term protection.',
  };
}

function buildSuggestions(
  password: string,
  stats: CharacterStats,
  patterns: DetectedPattern[],
  effectiveEntropyBits: number,
  hasPersonalInfoInput: boolean,
): string[] {
  const tips: string[] = [];

  const hasExactCommon = patterns.some(
    (p) => p.kind === 'common_password' || (p.kind === 'leetspeak' && p.start === 0 && p.end === password.length),
  );
  if (hasExactCommon) {
    tips.push('Replace this entirely with a randomly generated password or a 4+ word passphrase.');
  }

  if (patterns.some((p) => p.kind === 'personal_info')) {
    tips.push('Remove personal details (names, emails, or site names) that targeted attackers can easily guess.');
  }

  if (stats.length < 12) {
    tips.push(`Extend length to at least 12–16 characters (currently ${stats.length}). Every extra character multiplies search space.`);
  } else if (stats.length < 16 && effectiveEntropyBits < 75) {
    tips.push('Adding 4 more characters or another unrelated word gives a much stronger margin against fast GPU hashes.');
  }

  if (patterns.some((p) => p.kind === 'keyboard_walk')) {
    tips.push('Avoid adjacent keyboard runs like "qwerty" or "asdf"—mix unrelated characters or words instead.');
  }

  if (patterns.some((p) => p.kind === 'sequence')) {
    tips.push('Break up ascending or descending sequences like "1234" or "abcd".');
  }

  if (patterns.some((p) => p.kind === 'repeat')) {
    tips.push('Avoid repeating characters or short chunks back-to-back.');
  }

  if (patterns.some((p) => p.kind === 'date_year')) {
    tips.push('Avoid predictable years or dates, especially at the end of a password.');
  }

  const isMultiWordPassphrase = stats.spaces >= 2 && stats.length >= 16;
  if (!isMultiWordPassphrase) {
    if (stats.uppercase === 0 && stats.lowercase > 0) {
      tips.push('Mix uppercase and lowercase letters rather than using only lowercase.');
    }
    if (stats.digits === 0) {
      tips.push('Include digits in non-obvious positions (not just appended at the end).');
    }
    if (stats.symbols === 0) {
      tips.push('Add punctuation or symbols (like #, %, &, -) to expand the character pool.');
    }
  }

  if (password.length >= 6 && /^[A-Z][a-z]+[\d!@#$%^&*]+$/.test(password)) {
    tips.push('Avoid the common "CapitalWord + numbers/symbol" formula—attackers prioritize this exact layout.');
  }

  if (!hasPersonalInfoInput && tips.length === 0 && effectiveEntropyBits >= 75) {
    tips.push('Great password structure. Store it in a reputable password manager and enable 2FA where available.');
  } else if (tips.length === 0) {
    tips.push('Consider using a unique password generated specifically for each account.');
  }

  return tips.slice(0, 5);
}

export function evaluatePassword(
  rawPassword: string,
  personalInfo = '',
): PasswordAnalysis {
  const tooLong = rawPassword.length > MAX_EVALUATED_LENGTH;
  const password = tooLong ? rawPassword.slice(0, MAX_EVALUATED_LENGTH) : rawPassword;

  if (!password) {
    return {
      password: '',
      length: 0,
      tooLong: false,
      score: 0,
      tier: 'empty',
      tierLabel: 'No password yet',
      tierSummary: 'Start typing or generate a password to inspect its strength locally.',
      rawEntropyBits: 0,
      shannonEntropyBits: 0,
      effectiveEntropyBits: 0,
      characterStats: computeCharacterStats(''),
      patterns: [],
      checks: [
        { id: 'length12', label: 'At least 12 characters', detail: '16+ recommended', passed: false },
        { id: 'case', label: 'Upper & lowercase letters', detail: 'Mixed alphabet', passed: false },
        { id: 'digits', label: 'Includes numbers', detail: '0–9 anywhere', passed: false },
        { id: 'symbols', label: 'Includes symbols', detail: 'Special chars (!@#$...)', passed: false },
        { id: 'patterns', label: 'No common patterns', detail: 'No walks, sequences, or repeats', passed: true },
        { id: 'length16', label: 'Length 16+ (passphrase tier)', detail: 'Optional bonus', passed: false, optional: true },
      ],
      crackTimes: buildCrackTimes(0),
      suggestions: ['Type a password above or click Generate to test a strong random password or passphrase.'],
    };
  }

  const stats = computeCharacterStats(password);
  const rawEntropyBits =
    stats.poolSize > 0 ? stats.length * Math.log2(stats.poolSize) : 0;
  const shannonEntropyBits = computeShannonEntropy(password);

  const patterns: DetectedPattern[] = [];
  detectCommonAndLeet(password, patterns);
  detectRepeats(password, patterns);
  detectSequences(password, patterns);
  detectKeyboardWalks(password, patterns);
  detectDatesAndYears(password, patterns);

  const personalTerms = personalInfo.trim() ? [personalInfo] : [];
  if (personalTerms.length > 0) {
    detectPersonalInfo(password, personalTerms, patterns);
  }

  // Sort patterns by start position for clean rendering
  patterns.sort((a, b) => a.start - b.start || b.end - a.end);

  // Deduplicate overlapping penalties conservatively so a single substring isn't over-penalized
  let totalPenalty = 0;
  const penalizedRanges: Array<[number, number]> = [];
  const sortedBySeverity = [...patterns].sort((a, b) => b.penaltyBits - a.penaltyBits);
  for (const p of sortedBySeverity) {
    const overlaps = penalizedRanges.some(([s, e]) => p.start < e && p.end > s);
    if (!overlaps) {
      totalPenalty += p.penaltyBits;
      penalizedRanges.push([p.start, p.end]);
    } else {
      totalPenalty += p.penaltyBits * 0.25;
    }
  }

  // Blend pool entropy with Shannon entropy (rewards uniqueness without over-penalizing long passphrases)
  const baseEntropy = rawEntropyBits * 0.65 + shannonEntropyBits * 0.35;

  // Mild predictability penalty for "Capitalizedword1!" pattern
  const predictableLayoutPenalty =
    password.length >= 6 && password.length <= 16 && /^[A-Z][a-z]+[\d!@#$%^&*]{1,3}$/.test(password)
      ? 10
      : 0;

  let effectiveEntropyBits = Math.max(2, baseEntropy - totalPenalty - predictableLayoutPenalty);

  // Cap exact common passwords firmly in the weak zone
  if (patterns.some((p) => p.kind === 'common_password')) {
    effectiveEntropyBits = Math.min(effectiveEntropyBits, 14);
  } else if (
    patterns.some((p) => p.kind === 'leetspeak' && p.start === 0 && p.end === password.length)
  ) {
    effectiveEntropyBits = Math.min(effectiveEntropyBits, 22);
  }

  // Map effective entropy (0..105+ bits) smoothly to score (0..100)
  const rawScore = Math.round(Math.min(100, (effectiveEntropyBits / 98) * 100));
  const score = Math.max(0, Math.min(100, rawScore));
  const { tier, tierLabel, tierSummary } = buildTierInfo(score);

  const hasHighPattern = patterns.some((p) => p.severity === 'high');
  const hasAnyPattern = patterns.length > 0;
  const hasPersonalMatch = patterns.some((p) => p.kind === 'personal_info');

  const checks: RequirementCheck[] = [
    {
      id: 'length12',
      label: 'At least 12 characters',
      detail: `${stats.length} entered`,
      passed: stats.length >= 12,
    },
    {
      id: 'case',
      label: 'Upper & lowercase letters',
      detail: stats.uppercase > 0 && stats.lowercase > 0 ? `${stats.uppercase} upper, ${stats.lowercase} lower` : 'Add both cases',
      passed: stats.uppercase > 0 && stats.lowercase > 0,
    },
    {
      id: 'digits',
      label: 'Includes numbers',
      detail: stats.digits > 0 ? `${stats.digits} digit${stats.digits === 1 ? '' : 's'}` : 'None found',
      passed: stats.digits > 0,
    },
    {
      id: 'symbols',
      label: 'Includes symbols',
      detail: stats.symbols + stats.unicode > 0 ? `${stats.symbols + stats.unicode} symbol${stats.symbols + stats.unicode === 1 ? '' : 's'}` : 'None found',
      passed: stats.symbols + stats.unicode > 0,
    },
    {
      id: 'patterns',
      label: 'No common weak patterns',
      detail: hasHighPattern
        ? 'High-risk pattern detected'
        : hasAnyPattern
          ? `${patterns.length} pattern${patterns.length === 1 ? '' : 's'} flagged`
          : 'Clean structure',
      passed: !hasAnyPattern,
    },
    {
      id: 'length16',
      label: 'Length 16+ (passphrase tier)',
      detail: stats.length >= 16 ? 'Strong length margin' : `${16 - stats.length} more for ideal`,
      passed: stats.length >= 16,
      optional: true,
    },
  ];

  if (personalTerms.length > 0) {
    checks.push({
      id: 'personal',
      label: 'Free of personal info',
      detail: hasPersonalMatch ? 'Matches entered keyword' : 'No keyword overlap',
      passed: !hasPersonalMatch,
    });
  }

  return {
    password,
    length: stats.length,
    tooLong,
    score,
    tier,
    tierLabel,
    tierSummary,
    rawEntropyBits: Math.round(rawEntropyBits * 10) / 10,
    shannonEntropyBits: Math.round(shannonEntropyBits * 10) / 10,
    effectiveEntropyBits: Math.round(effectiveEntropyBits * 10) / 10,
    characterStats: stats,
    patterns,
    checks,
    crackTimes: buildCrackTimes(effectiveEntropyBits),
    suggestions: buildSuggestions(
      password,
      stats,
      patterns,
      effectiveEntropyBits,
      personalTerms.length > 0,
    ),
  };
}
