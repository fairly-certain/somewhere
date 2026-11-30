// The staff desk: sign staff in and out of a shift with their badge.

import { createSession, record, start, type Session } from '../shared/session.ts';

export interface StaffDesk {
  session: Session;
  onDuty: Set<string>;
  chimes: { hz: number; length: number }[];
  badge(staffId: string): 'in' | 'out';
  menu(): { name: string; label: string; active: boolean }[];
}

export function createStaffDesk(): StaffDesk {
  const session = createSession('staff');
  const onDuty = new Set<string>();
  const chimes: { hz: number; length: number }[] = [];
  start(session);
  return {
    session,
    onDuty,
    chimes,
    badge(staffId) {
      record(session, staffId, true);
      if (onDuty.has(staffId)) {
        onDuty.delete(staffId);
        chimes.push({ hz: 660, length: 200 });
        return 'out';
      }
      onDuty.add(staffId);
      chimes.push({ hz: 880, length: 120 });
      return 'in';
    },
    menu() {
      return [
        { name: 'scan', label: 'Badge', active: true },
        { name: 'finish', label: 'End shift', active: onDuty.size === 0 },
      ];
    },
  };
}
