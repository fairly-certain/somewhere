import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { classify, createIdentifyDesk } from '../src/desks/identify.ts';
import { createIssuesDesk, LOAN_LIMIT } from '../src/desks/issues.ts';
import { createRemovalDesk } from '../src/desks/removal.ts';
import { createReturnsDesk, DAY_MS, lateFeeCents } from '../src/desks/returns.ts';
import { createStaffDesk } from '../src/desks/staff.ts';
import { createStockDesk } from '../src/desks/stock.ts';

describe('returns desk', () => {
  it('charges whole late days and cues a warning', () => {
    const desk = createReturnsDesk();
    const result = desk.scan({ code: 'C1', dueAt: 0 }, 2 * DAY_MS);
    assert.equal(result.feeCents, 20);
    assert.equal(desk.cues.history.at(-1)?.kind, 'warning');
  });

  it('charges nothing on time', () => {
    assert.equal(lateFeeCents(DAY_MS, DAY_MS), 0);
  });

  it('enables undo after a scan', () => {
    const desk = createReturnsDesk();
    assert.equal(desk.toolbar().find((c) => c.id === 'undo')?.disabled, true);
    desk.scan({ code: 'C1', dueAt: DAY_MS }, 0);
    assert.equal(desk.toolbar().find((c) => c.id === 'undo')?.disabled, false);
  });
});

describe('issues desk', () => {
  it('lends below the limit and refuses at it', () => {
    const desk = createIssuesDesk();
    assert.equal(desk.issue('C1', 0), true);
    assert.equal(desk.issue('C2', LOAN_LIMIT), false);
    assert.deepEqual(desk.cues.history.map((cue) => cue.kind), ['success', 'error']);
  });
});

describe('removal desk', () => {
  it('records the reason', () => {
    const desk = createRemovalDesk();
    desk.remove('C9', 'damaged');
    assert.equal(desk.session.journal[0].reason, 'damaged');
    assert.equal(desk.beeps.length, 1);
  });
});

describe('stock desk', () => {
  it('flags an empty shelf and passes a full one', () => {
    const desk = createStockDesk();
    assert.equal(desk.count('T1', 0).low, true);
    assert.equal(desk.count('T2', 5).low, false);
  });
});

describe('staff desk', () => {
  it('signs a badge in and then out', () => {
    const desk = createStaffDesk();
    assert.equal(desk.badge('S1'), 'in');
    assert.equal(desk.badge('S1'), 'out');
    assert.equal(desk.onDuty.size, 0);
  });
});

describe('identify desk', () => {
  it('recognises members and rejects noise', () => {
    const desk = createIdentifyDesk();
    assert.equal(desk.identify('M123456'), 'member');
    assert.equal(classify('hello'), 'unknown');
    assert.equal(classify('12345'), 'unknown');
  });
});
