import { PASSPHRASE_WORDS } from '../data/commonPasswords';

export interface RandomPasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseOptions {
  wordCount: number;
  separator: '-' | '.' | '_' | ' ';
  capitalize: boolean;
  includeNumber: boolean;
}

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}:;,.?';
const AMBIGUOUS = new Set(['0', 'O', 'o', '1', 'l', 'I', '|']);

/**
 * Generates a uniform random integer in [0, max) using Web Crypto with rejection sampling
 * to eliminate modulo bias.
 */
function secureRandomInt(max: number): number {
  if (max <= 0 || !Number.isInteger(max)) {
    throw new Error('secureRandomInt requires a positive integer bound');
  }
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error('Cryptographically secure random generator is unavailable in this environment');
  }

  const range = 0x100000000; // 2^32
  const limit = range - (range % max);
  const buffer = new Uint32Array(1);
  let value = 0;
  do {
    cryptoApi.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return value % max;
}

function filterAmbiguous(chars: string, exclude: boolean): string {
  if (!exclude) return chars;
  return chars
    .split('')
    .filter((ch) => !AMBIGUOUS.has(ch))
    .join('');
}

export function generateRandomPassword(options: RandomPasswordOptions): string {
  const length = Math.max(8, Math.min(64, Math.round(options.length)));

  const pools: string[] = [];
  if (options.lowercase) pools.push(filterAmbiguous(LOWER, options.excludeAmbiguous));
  if (options.uppercase) pools.push(filterAmbiguous(UPPER, options.excludeAmbiguous));
  if (options.digits) pools.push(filterAmbiguous(DIGITS, options.excludeAmbiguous));
  if (options.symbols) pools.push(filterAmbiguous(SYMBOLS, options.excludeAmbiguous));

  // Fallback to lowercase + digits if user turned off every set
  const activePools = pools.length > 0 ? pools : [LOWER, DIGITS];
  const combined = activePools.join('');

  const chars: string[] = [];

  // Guarantee at least one character from each enabled pool
  for (const pool of activePools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomInt(pool.length)]);
    }
  }

  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]);
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function generatePassphrase(options: PassphraseOptions): string {
  const count = Math.max(3, Math.min(8, Math.round(options.wordCount)));
  const words: string[] = [];

  for (let i = 0; i < count; i += 1) {
    const word = PASSPHRASE_WORDS[secureRandomInt(PASSPHRASE_WORDS.length)];
    words.push(options.capitalize ? word[0].toUpperCase() + word.slice(1) : word);
  }

  if (options.includeNumber) {
    const num = secureRandomInt(90) + 10; // 2-digit number 10..99
    const pos = secureRandomInt(words.length);
    words[pos] = `${words[pos]}${num}`;
  }

  return words.join(options.separator);
}
