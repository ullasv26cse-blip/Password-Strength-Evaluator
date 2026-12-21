export interface BreachCheckResult {
  status: 'safe' | 'pwned' | 'error';
  count: number;
  prefix?: string;
  message: string;
}

const DEFAULT_HIBP_RANGE_URL = 'https://api.pwnedpasswords.com/range';

function getHibpBaseUrl(): string {
  const configured = import.meta.env.VITE_HIBP_API_URL as string | undefined;
  const trimmed = configured?.trim();
  return (trimmed && trimmed.length > 0 ? trimmed : DEFAULT_HIBP_RANGE_URL).replace(/\/+$/, '');
}

async function sha1Hex(text: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API is unavailable in this browser context.');
  }
  const encoded = new TextEncoder().encode(text);
  const hashBuffer = await subtle.digest('SHA-1', encoded);
  const hashBytes = new Uint8Array(hashBuffer);
  return Array.from(hashBytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

/**
 * Checks whether a password appears in known public breaches using the k-anonymity
 * range model. Only the first 5 characters of the SHA-1 hash are ever transmitted.
 */
export async function checkPasswordBreach(password: string): Promise<BreachCheckResult> {
  if (!password) {
    return { status: 'error', count: 0, message: 'Enter a password before running a breach check.' };
  }

  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), 8000);

  try {
    const hash = await sha1Hex(password);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    const response = await fetch(`${getHibpBaseUrl()}/${prefix}`, {
      method: 'GET',
      headers: {
        'Add-Padding': 'true',
      },
      signal: controller.signal,
    });

    if (!response.ok) {
      return {
        status: 'error',
        count: 0,
        prefix,
        message: `Breach check service returned HTTP ${response.status}. Try again later.`,
      };
    }

    const body = await response.text();
    const lines = body.split(/\r?\n/);

    for (const line of lines) {
      const [lineSuffix, countText] = line.split(':');
      if (lineSuffix?.trim().toUpperCase() === suffix) {
        const count = Number.parseInt(countText?.trim() ?? '0', 10);
        if (count > 0) {
          return {
            status: 'pwned',
            count,
            prefix,
            message: `Found in ${count.toLocaleString()} public breach record${count === 1 ? '' : 's'}. Do not use this password.`,
          };
        }
      }
    }

    return {
      status: 'safe',
      count: 0,
      prefix,
      message: 'No match found in the Have I Been Pwned breach dataset.',
    };
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    return {
      status: 'error',
      count: 0,
      message: isAbort
        ? 'Breach check timed out. Local strength evaluation is still complete.'
        : 'Could not reach the breach check API (offline or blocked). Local evaluation still works normally.',
    };
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}
