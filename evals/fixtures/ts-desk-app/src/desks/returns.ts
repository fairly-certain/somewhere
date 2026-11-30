// The returns desk: scan a copy back in and charge a late fee when it is overdue.

import { createCuePlayer, type CuePlayer } from '../shared/cue.ts';
import { buildToolbar, type Control } from '../shared/controls.ts';
import { createSession, record, start, undo, type Session } from '../shared/session.ts';

export const DAY_MS = 24 * 60 * 60 * 1000;
export const FEE_PER_DAY_CENTS = 10;

export interface Loan {
  code: string;
  dueAt: number;
}

export interface ReturnsDesk {
  session: Session;
  cues: CuePlayer;
  scan(loan: Loan, returnedAt: number): { code: string; feeCents: number };
  undoLast(): void;
  toolbar(): Control[];
}

// Whole days late, counting any part of a day as a day.
export function daysLate(dueAt: number, returnedAt: number): number {
  if (returnedAt <= dueAt) {
    return 0;
  }
  return Math.floor((returnedAt - dueAt) / DAY_MS);
}

export function lateFeeCents(dueAt: number, returnedAt: number): number {
  return daysLate(dueAt, returnedAt) * FEE_PER_DAY_CENTS;
}

export function createReturnsDesk(): ReturnsDesk {
  const session = createSession('returns');
  const cues = createCuePlayer();
  start(session);
  return {
    session,
    cues,
    scan(loan, returnedAt) {
      const feeCents = lateFeeCents(loan.dueAt, returnedAt);
      record(session, loan.code, true);
      cues.play(feeCents > 0 ? 'warning' : 'success');
      return { code: loan.code, feeCents };
    },
    undoLast() {
      undo(session);
    },
    toolbar() {
      return buildToolbar('returns', { canUndo: session.journal.length > 0, canFinish: true, muted: cues.muted });
    },
  };
}
