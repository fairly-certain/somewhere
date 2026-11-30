package repositorypicker

import (
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
)

func (m Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		width, height := msg.Width, msg.Height
		if width < 40 {
			width = 40
		}
		if height < 12 {
			height = 12
		}
		m.list.SetSize(width, height)
	case metadataMsg:
		m.loading = false
		m.list.StopSpinner()
		var command tea.Cmd
		if msg.err == nil {
			previous, untouched := m.selectedRepository(), m.list.Index() == 1 && m.list.FilterState() == list.Unfiltered
			m.targets = workFirst(msg.targets)
			command = m.list.SetItems(repositoryItems(m.targets))
			if m.list.FilterState() == list.Unfiltered {
				m.reselect(previous, untouched)
			}
		} else {
			command = m.list.NewStatusMessage("metadata unavailable: " + msg.err.Error())
		}
		m.updateTitle()
		return m, command
	case tea.KeyPressMsg:
		if command, handled := m.handleKey(msg); handled {
			return m, command
		}
	}
	updated, command := m.list.Update(message)
	m.list = updated
	return m, command
}

func (m *Model) handleKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	stroke := msg.String()
	filtering := m.list.FilterState() == list.Filtering
	switch {
	case stroke == "ctrl+c" || stroke == "q":
		m.result = Result{Cancelled: true}
		return tea.Quit, true
	case stroke == "esc" && m.list.FilterState() == list.Unfiltered:
		m.result = Result{Cancelled: true}
		return tea.Quit, true
	case !filtering && stroke == "enter":
		return m.chooseSelected(), true
	case !filtering && key.Matches(msg, m.keys.All):
		m.result = Result{All: true, Editor: m.editors[m.editor], Action: m.actions[m.action]}
		return tea.Quit, true
	case !filtering && key.Matches(msg, m.keys.Editor):
		m.editor = (m.editor + 1) % len(m.editors)
		m.updateTitle()
		return m.list.NewStatusMessage("editor: " + m.editors[m.editor]), true
	case !filtering && key.Matches(msg, m.keys.Action):
		m.action = (m.action + 1) % len(m.actions)
		m.updateTitle()
		return m.list.NewStatusMessage("action: " + m.actions[m.action]), true
	case !filtering && shouldStartFilter(msg):
		m.list.SetFilterState(list.Filtering)
		updated, command := m.list.Update(msg)
		m.list = updated
		return command, true
	}
	return nil, false
}

func shouldStartFilter(msg tea.KeyPressMsg) bool {
	text := msg.Key().Text
	if text == "" || len([]rune(text)) != 1 {
		return false
	}
	return !strings.Contains("eaqjk.?", strings.ToLower(text))
}

func (m *Model) chooseSelected() tea.Cmd {
	selected, ok := m.list.SelectedItem().(repositoryItem)
	if !ok {
		return m.list.NewStatusMessage("select a repository")
	}
	m.result = Result{Repository: selected.target.Repository, All: selected.all, Editor: m.editors[m.editor], Action: m.actions[m.action]}
	return tea.Quit
}

// workFirst moves repositories with work in them, off the default branch or
// modified, ahead of the clean master checkouts, keeping manifest order within
// each group. On a 54-repository machine the ticket's two repositories were
// otherwise buried among dozens of untouched services.
func workFirst(targets []Repository) []Repository {
	active := make([]Repository, 0, len(targets))
	idle := make([]Repository, 0, len(targets))
	for _, target := range targets {
		if target.Dirty || (target.Branch != "" && target.Branch != "master" && target.Branch != "main") {
			active = append(active, target)
		} else {
			idle = append(idle, target)
		}
	}
	return append(active, idle...)
}

func (m Model) selectedRepository() string {
	if selected, ok := m.list.SelectedItem().(repositoryItem); ok && !selected.all {
		return selected.target.Repository
	}
	return ""
}

// reselect keeps the cursor on the repository the person chose, or, if they
// had not moved yet, puts it on the first repository of the new order.
func (m *Model) reselect(previous string, untouched bool) {
	if untouched || previous == "" {
		if len(m.targets) > 0 {
			m.list.Select(1)
		}
		return
	}
	for index, item := range m.list.Items() {
		if selected, ok := item.(repositoryItem); ok && !selected.all && selected.target.Repository == previous {
			m.list.Select(index)
			return
		}
	}
}
