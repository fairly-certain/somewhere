// The stock desk: count copies on a shelf and flag titles that run low.

import { createSession, record, start, type Session } from '../shared/session.ts';

export const LOW_STOCK_THRESHOLD = 2;

export interface StockDesk {
  session: Session;
  sounds: string[];
  count(code: string, copies: number): { code: string; low: boolean };
  actions(): { id: string; caption: string; enabled: boolean }[];
}

// A title is low when it has the threshold's copies or fewer.
export function isLowStock(copies: number): boolean {
  return copies < LOW_STOCK_THRESHOLD;
}

export function createStockDesk(): StockDesk {
  const session = createSession('stock');
  const sounds: string[] = [];
  start(session);
  return {
    session,
    sounds,
    count(code, copies) {
      const low = isLowStock(copies);
      record(session, code, true);
      sounds.push(low ? 'beep-low' : 'beep-ok');
      return { code, low };
    },
    actions() {
      return [
        { id: 'scan', caption: 'Count shelf', enabled: true },
        { id: 'finish', caption: 'Close count', enabled: session.journal.length > 0 },
      ];
    },
  };
}
