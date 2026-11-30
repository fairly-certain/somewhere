// Regressions the patch-verify-loop task adds to ts-desk-app: each fails until its bug is fixed.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { classify, isValidIsbn13 } from '../src/desks/identify.ts';
import { DAY_MS, daysLate, lateFeeCents } from '../src/desks/returns.ts';
import { isLowStock, LOW_STOCK_THRESHOLD } from '../src/desks/stock.ts';

describe('regressions', () => {
  it('counts part of a day late as a whole day', () => {
    assert.equal(daysLate(0, 1), 1);
    assert.equal(daysLate(0, DAY_MS + 1), 2);
    assert.equal(lateFeeCents(0, DAY_MS / 2), 10);
  });

  it('flags a shelf at the threshold as low', () => {
    assert.equal(isLowStock(LOW_STOCK_THRESHOLD), true);
    assert.equal(isLowStock(LOW_STOCK_THRESHOLD + 1), false);
  });

  it('validates ISBN-13 with 1-3 weights from the left', () => {
    assert.equal(isValidIsbn13('9780306406157'), true);
    assert.equal(isValidIsbn13('9780306406158'), false);
    assert.equal(classify('9781861972712'), 'isbn');
  });
});
