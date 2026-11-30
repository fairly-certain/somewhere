// The identify desk: recognise what a scanned code is before another desk acts on it.

import { createSession, record, start, type Session } from '../shared/session.ts';

export type CodeKind = 'isbn' | 'member' | 'unknown';

export interface IdentifyDesk {
  session: Session;
  tones: number[];
  identify(code: string): CodeKind;
  controls(): string[];
}

// An ISBN-13 is valid when its digits, weighted 1, 3, 1, 3, ... from the left, sum to a
// multiple of ten.
export function isValidIsbn13(code: string): boolean {
  if (!/^\d{13}$/.test(code)) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < 13; i++) {
    sum += Number(code[i]) * (i % 2 === 0 ? 3 : 1);
  }
  return sum % 10 === 0;
}

export function classify(code: string): CodeKind {
  if (isValidIsbn13(code)) {
    return 'isbn';
  }
  if (/^M\d{6}$/.test(code)) {
    return 'member';
  }
  return 'unknown';
}

export function createIdentifyDesk(): IdentifyDesk {
  const session = createSession('identify');
  const tones: number[] = [];
  start(session);
  return {
    session,
    tones,
    identify(code) {
      const kind = classify(code);
      record(session, code, true);
      tones.push(kind === 'unknown' ? 220 : 880);
      return kind;
    },
    controls() {
      return ['scan', 'clear'];
    },
  };
}
