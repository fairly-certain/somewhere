import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { buildToolbar } from '../src/shared/controls.ts';
import { createCuePlayer, cueFor } from '../src/shared/cue.ts';
import { formatCount } from '../src/shared/format.ts';
import { createSession, finish, record, start, undo } from '../src/shared/session.ts';

describe('cue', () => {
  it('gives each kind its own tone', () => {
    assert.equal(cueFor('success').frequencyHz, 880);
    assert.equal(cueFor('error').durationMs, 400);
  });

  it('records what it plays and nothing when muted', () => {
    const player = createCuePlayer();
    player.play('success');
    player.muted = true;
    assert.equal(player.play('error'), undefined);
    assert.deepEqual(player.history.map((cue) => cue.kind), ['success']);
  });
});

describe('controls', () => {
  it('disables undo and finish until they apply', () => {
    const toolbar = buildToolbar('returns', { canUndo: false, canFinish: false, muted: false });
    assert.deepEqual(toolbar.map((c) => c.id), ['scan', 'undo', 'mute', 'finish']);
    assert.equal(toolbar.find((c) => c.id === 'undo')?.disabled, true);
    assert.equal(toolbar.find((c) => c.id === 'mute')?.label, 'Mute');
  });
});

describe('session', () => {
  it('records scans and counts the good ones when it finishes', () => {
    const session = createSession('test');
    start(session);
    record(session, 'A', true);
    record(session, 'B', true);
    undo(session);
    assert.equal(finish(session), 1);
    assert.equal(session.state, 'closed');
  });

  it('refuses to start twice', () => {
    const session = createSession('test');
    start(session);
    assert.throws(() => start(session), /cannot start a scanning session/);
  });

  it('blocks on a refused scan', () => {
    const session = createSession('test');
    start(session);
    record(session, 'A', false, 'on hold');
    assert.equal(session.state, 'blocked');
  });
});

describe('format', () => {
  it('pluralises counts', () => {
    assert.equal(formatCount(1, 'scan'), '1 scan');
    assert.equal(formatCount(3, 'scan'), '3 scans');
  });
});
