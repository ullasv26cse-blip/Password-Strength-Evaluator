# PassScope — Password Strength Evaluator

A fast, privacy-first web application for evaluating password strength, spotting weak patterns, generating cryptographically secure passwords or passphrases, and comparing candidate passwords side-by-side.

All core analysis runs **100% locally in your browser** — passwords are never stored, logged, or transmitted.

## Features

- **Real-Time Strength Evaluation (`Evaluator`)**
  - Blended pool and Shannon entropy estimation with conservative pattern penalties (`0–100` score and 5-tier rating: *Very Weak*, *Weak*, *Fair*, *Strong*, *Very Strong*).
  - Crack-time estimates across four attack models: Online (rate-limited), Online (unthrottled), Offline slow hash (Argon2 / bcrypt), and Offline fast hash (MD5 / SHA-256 rig).
  - Weak pattern detection with inline highlights (when revealed): common breached passwords, leetspeak substitutions (`@` → `a`, `0` → `o`, etc.), keyboard walks (`qwerty`, `asdfgh`), ascending/descending sequences (`1234`, `abcd`), repeated characters/chunks, calendar years/dates, and optional personal keyword overlap.
  - Security checklist, character composition bars (length, unique count, pool size), and tailored actionable suggestions.
- **Cryptographic Generator (`Generator`)**
  - **Random password mode**: length 8–64, toggle uppercase, lowercase, digits, symbols, and option to exclude ambiguous characters (`0`, `O`, `1`, `l`, `I`, `|`).
  - **Memorable passphrase mode**: diceware-style 3–8 word passphrases with configurable separator, capitalization, and optional 2-digit number.
  - Powered by `crypto.getRandomValues()` with rejection sampling to avoid modulo bias.
- **Side-by-Side Comparison (`Compare`)**
  - Compare up to 4 candidate passwords in-memory (masked by default with per-row visibility toggle) to identify the strongest option.
- **Opt-In Breach Check (k-Anonymity)**
  - Optionally checks the password against the Have I Been Pwned Pwned Passwords range API using Web Crypto `SHA-1`.
  - Only the **first 5 hex characters** of the hash leave the browser (`Add-Padding: true` enabled).
- **Accessible Light & Dark Themes**
  - Clean responsive interface built with semantic HTML, keyboard focus indicators, and automatic system color-scheme preference.

## Tech Stack

- **React 19** + **TypeScript**
- **Vite 8**
- **Vanilla CSS** (custom design tokens, responsive grid, light/dark themes)
- **lucide-react** (icons)
- **Vitest** (unit tests)

## Project Structure

```text
├── .env.example
├── index.html
├── src/
│   ├── components/
│   │   ├── ComparePanel.tsx       # Side-by-side local password comparison
│   │   ├── GeneratorPanel.tsx     # Random password & passphrase generator
│   │   ├── Header.tsx             # Navigation tabs & theme switcher
│   │   ├── PatternBreakdown.tsx   # Inline pattern highlighter & breakdown list
│   │   └── StrengthMeter.tsx      # 5-segment score meter & entropy readout
│   ├── data/
│   │   └── commonPasswords.ts     # Curated common password list & passphrase wordlist
│   ├── utils/
│   │   ├── hibpChecker.ts         # Opt-in k-anonymity breach checker (Web Crypto SHA-1)
│   │   ├── passwordAnalyzer.ts    # Core entropy, pattern, and crack-time engine
│   │   ├── passwordAnalyzer.test.ts # Unit tests for analyzer and generator
│   │   └── passwordGenerator.ts   # CSPRNG password & passphrase generator
│   ├── App.tsx
│   ├── index.css
│   └── main.tsx
└── vite.config.ts
```

## Getting Started

### Prerequisites

- **Node.js** 18+ (tested with v22)
- **npm** 9+

### Installation

```bash
git clone https://github.com/ullasv26cse-blip/Password-Strength-Evaluator.git
cd Password-Strength-Evaluator
npm install
```

### Environment Variables

No environment variables are required for local evaluation or generation. To customize the optional k-anonymity breach lookup endpoint, copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

| Variable | Description | Default |
| --- | --- | --- |
| `VITE_HIBP_API_URL` | Base URL for k-anonymity SHA-1 prefix range checks | `https://api.pwnedpasswords.com/range` |

### Scripts

```bash
npm run dev      # Start local Vite dev server
npm test         # Run Vitest unit tests
npm run lint     # Run oxlint static checks
npm run build    # Type-check with tsc and build production bundle
npm run preview  # Preview the production build locally
```

## Security & Privacy Note

- Passwords entered in the **Evaluator** and **Compare** views live strictly in React component memory and are cleared on page refresh. No password values are saved to `localStorage`, `sessionStorage`, or cookies. Only your light/dark theme preference is stored in `localStorage`.
- Entropy and crack-time estimates are heuristic models intended for educational and guidance purposes. Always use unique passwords stored in a reputable password manager and enable multi-factor authentication (MFA).
