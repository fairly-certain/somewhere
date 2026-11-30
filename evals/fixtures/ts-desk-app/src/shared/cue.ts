// Audio cues a desk plays after a scan. Tests and the fixture record cues instead of
// playing sound, so the module has no audio dependency.

export type CueKind = 'success' | 'warning' | 'error';

export interface Cue {
  kind: CueKind;
  frequencyHz: number;
  durationMs: number;
}

const TONES: Record<CueKind, { frequencyHz: number; durationMs: number }> = {
  success: { frequencyHz: 880, durationMs: 120 },
  warning: { frequencyHz: 660, durationMs: 200 },
  error: { frequencyHz: 220, durationMs: 400 },
};

export function cueFor(kind: CueKind): Cue {
  const tone = TONES[kind];
  return { kind, frequencyHz: tone.frequencyHz, durationMs: tone.durationMs };
}

export interface CuePlayer {
  muted: boolean;
  history: Cue[];
  play(kind: CueKind): Cue | undefined;
}

export function createCuePlayer(muted = false): CuePlayer {
  const player: CuePlayer = {
    muted,
    history: [],
    play(kind: CueKind): Cue | undefined {
      if (player.muted) {
        return undefined;
      }
      const cue = cueFor(kind);
      player.history.push(cue);
      return cue;
    },
  };
  return player;
}
