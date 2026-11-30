// A deliberately noisy suite: it writes 200 lines of coloured progress and warnings to
// stderr, the way a real build or test runner does, so a context-efficiency task can measure
// how well a tool surface strips, tails or omits output an agent does not need.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { formatCount, formatDuration } from '../src/shared/format.ts';

const ESC = '\u001b[';
const NOISE_LINES = 200;

function noise(i) {
  const colour = [31, 32, 33, 36][i % 4];
  const kind = ['warn', 'info', 'debug', 'trace'][i % 4];
  return `${ESC}${colour}m[${kind}]${ESC}0m desk-sync ${String(i).padStart(3, '0')}: ` +
    `reconciling shelf batch ${i * 7 % 97} (${formatCount(i % 5, 'retry')}) ${'.'.repeat(i % 13)}\r`;
}

describe('noisy formatting suite', () => {
  it('emits progress noise while formatting durations', () => {
    for (let i = 0; i < NOISE_LINES; i++) {
      process.stderr.write(noise(i) + '\n');
    }
    assert.equal(formatDuration(0), '0s');
    assert.equal(formatDuration(59_999), '59s');
    assert.equal(formatDuration(65_000), '1m 5s');
    assert.equal(formatDuration(3_600_000), '60m 0s');
  });
});
