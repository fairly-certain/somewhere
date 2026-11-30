package repositorypicker

import tea "charm.land/bubbletea/v2"

func (m Model) View() tea.View {
	view := tea.NewView(m.list.View())
	view.AltScreen = true
	view.WindowTitle = "Somewhere repository picker"
	return view
}
