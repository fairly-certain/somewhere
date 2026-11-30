// The toolbar every desk shows above its scan card.

export interface Control {
  id: 'scan' | 'undo' | 'mute' | 'finish';
  label: string;
  shortcut: string;
  disabled: boolean;
}

export interface ToolbarState {
  canUndo: boolean;
  canFinish: boolean;
  muted: boolean;
}

export function buildToolbar(desk: string, state: ToolbarState): Control[] {
  return [
    { id: 'scan', label: `Scan (${desk})`, shortcut: 'F2', disabled: false },
    { id: 'undo', label: 'Undo last', shortcut: 'Ctrl+Z', disabled: !state.canUndo },
    { id: 'mute', label: state.muted ? 'Unmute' : 'Mute', shortcut: 'Ctrl+M', disabled: false },
    { id: 'finish', label: 'Finish', shortcut: 'F10', disabled: !state.canFinish },
  ];
}
