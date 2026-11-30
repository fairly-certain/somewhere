// The issues desk: lend a copy to a member, refusing a member at their loan limit.

import { createCuePlayer, type CuePlayer } from '../shared/cue.ts';
import { buildToolbar, type Control } from '../shared/controls.ts';
import { createSession, record, start, undo, type Session } from '../shared/session.ts';

export const LOAN_LIMIT = 6;

export interface IssuesDesk {
  session: Session;
  cues: CuePlayer;
  issue(code: string, memberLoans: number): boolean;
  undoLast(): void;
  toolbar(): Control[];
}

export function createIssuesDesk(): IssuesDesk {
  const session = createSession('issues');
  const cues = createCuePlayer();
  start(session);
  return {
    session,
    cues,
    issue(code, memberLoans) {
      if (memberLoans >= LOAN_LIMIT) {
        cues.play('error');
        return false;
      }
      record(session, code, true);
      cues.play('success');
      return true;
    },
    undoLast() {
      undo(session);
    },
    toolbar() {
      return buildToolbar('issues', { canUndo: session.journal.length > 0, canFinish: true, muted: cues.muted });
    },
  };
}
