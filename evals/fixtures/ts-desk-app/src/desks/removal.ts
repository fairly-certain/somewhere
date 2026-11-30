// The removal desk: withdraw damaged or lost copies from the catalogue.

import { createSession, record, start, type Session } from '../shared/session.ts';

export type RemovalReason = 'damaged' | 'lost' | 'outdated';

export interface Beep {
  tone: number;
  ms: number;
}

export interface Button {
  key: string;
  text: string;
  off: boolean;
}

export interface RemovalDesk {
  session: Session;
  beeps: Beep[];
  remove(code: string, reason: RemovalReason): void;
  buttons(): Button[];
}

export function createRemovalDesk(): RemovalDesk {
  const session = createSession('removal');
  const beeps: Beep[] = [];
  start(session);
  return {
    session,
    beeps,
    remove(code, reason) {
      record(session, code, true, reason);
      beeps.push({ tone: 880, ms: 120 });
    },
    buttons() {
      return [
        { key: 'scan', text: 'Scan item', off: false },
        { key: 'finish', text: 'Done', off: session.journal.length === 0 },
      ];
    },
  };
}
