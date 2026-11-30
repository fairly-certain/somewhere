// The scan session every desk runs: a small state machine over a journal of scans.
//
//   idle --start--> scanning --record(blocked)--> blocked --resolveBlock--> scanning
//   scanning --fail(network)--> retrying --retry--> scanning   (at most MAX_RETRIES)
//   scanning --fail(fatal)--> closed
//   scanning --finish--> closed

export type SessionState = 'idle' | 'scanning' | 'blocked' | 'retrying' | 'closed';

export type EntryStatus = 'ok' | 'blocked' | 'resolved';

export interface JournalEntry {
  code: string;
  status: EntryStatus;
  reason?: string;
}

export interface SessionError {
  kind: 'network' | 'fatal';
  message: string;
}

export interface Session {
  desk: string;
  state: SessionState;
  journal: JournalEntry[];
  errors: SessionError[];
  retries: number;
}

export const MAX_RETRIES = 3;

export function createSession(desk: string): Session {
  return { desk, state: 'idle', journal: [], errors: [], retries: 0 };
}

export function start(session: Session): void {
  if (session.state !== 'idle') {
    throw new Error(`cannot start a ${session.state} session`);
  }
  session.state = 'scanning';
}

export function isBlocked(session: Session): boolean {
  return session.journal.some((entry) => entry.status === 'blocked');
}

export function record(session: Session, code: string, ok: boolean, reason?: string): JournalEntry {
  if (session.state !== 'scanning' || isBlocked(session)) {
    throw new Error(`cannot record in a ${session.state} session`);
  }
  const entry: JournalEntry = { code, status: ok ? 'ok' : 'blocked', reason };
  session.journal.push(entry);
  if (!ok) {
    session.state = 'blocked';
  }
  return entry;
}

export function resolveBlock(session: Session): void {
  if (session.state !== 'blocked') {
    throw new Error(`cannot resolve a ${session.state} session`);
  }
  session.state = 'scanning';
}

export function undo(session: Session): JournalEntry | undefined {
  if (session.state !== 'scanning') {
    return undefined;
  }
  return session.journal.pop();
}

export function fail(session: Session, error: SessionError): void {
  session.errors.push(error);
  session.state = 'closed';
}

export function retry(session: Session): void {
  if (session.state !== 'retrying') {
    throw new Error(`cannot retry a ${session.state} session`);
  }
  session.retries += 1;
  session.state = 'scanning';
}

export function finish(session: Session): number {
  if (session.state !== 'scanning') {
    throw new Error(`cannot finish a ${session.state} session`);
  }
  session.state = 'closed';
  return session.journal.filter((entry) => entry.status === 'ok').length;
}
