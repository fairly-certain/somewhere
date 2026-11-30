package scriptpicker

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// Script describes one selectable package script in the picker UI.
type Script struct {
	Name    string `json:"name" yaml:"name"`
	Command string `json:"command" yaml:"command"`
}

type Options struct {
	Machine    string
	Repository string
	Scripts    []Script
	NoColor    bool
}

type Result struct {
	Script    string
	Cancelled bool
}

type item struct{ script Script }

func (i item) Title() string       { return i.script.Name }
func (i item) Description() string { return i.script.Command }
func (i item) FilterValue() string { return i.script.Name + " " + i.script.Command }

type Model struct {
	list   list.Model
	result Result
}

func New(options Options) Model {
	items := make([]list.Item, len(options.Scripts))
	for index := range options.Scripts {
		items[index] = item{script: options.Scripts[index]}
	}
	delegate := list.NewDefaultDelegate()
	delegate.SetSpacing(0)
	model := list.New(items, delegate, 100, 28)
	model.Title = fmt.Sprintf("Run package script — %s • %s", options.Machine, options.Repository)
	model.SetStatusBarItemName("script", "scripts")
	model.Filter = list.DefaultFilter
	model.InfiniteScrolling = true
	model.DisableQuitKeybindings()
	if options.NoColor {
		applyNoColor(&model, &delegate)
	}
	return Model{list: model}
}

func (m Model) Init() tea.Cmd { return nil }

func (m Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.list.SetSize(max(40, msg.Width), max(12, msg.Height))
	case tea.KeyPressMsg:
		stroke := msg.String()
		filtering := m.list.FilterState() == list.Filtering
		if stroke == "ctrl+c" || stroke == "q" || (stroke == "esc" && m.list.FilterState() == list.Unfiltered) {
			m.result.Cancelled = true
			return m, tea.Quit
		}
		if !filtering && stroke == "enter" {
			selected, ok := m.list.SelectedItem().(item)
			if ok {
				m.result.Script = selected.script.Name
				return m, tea.Quit
			}
		}
		if !filtering && printableFilterKey(msg) {
			m.list.SetFilterState(list.Filtering)
			updated, command := m.list.Update(msg)
			m.list = updated
			return m, command
		}
	}
	updated, command := m.list.Update(message)
	m.list = updated
	return m, command
}

func printableFilterKey(msg tea.KeyPressMsg) bool {
	text := msg.Key().Text
	return text != "" && len([]rune(text)) == 1 && !strings.Contains("qjk?", strings.ToLower(text))
}

func (m Model) View() tea.View {
	view := tea.NewView(m.list.View())
	view.AltScreen = true
	view.WindowTitle = "Somewhere package script picker"
	return view
}

func (m Model) Result() Result { return m.result }

func applyNoColor(model *list.Model, delegate *list.DefaultDelegate) {
	plain := func(style lipgloss.Style) lipgloss.Style {
		return style.UnsetForeground().UnsetBackground().UnsetBorderForeground()
	}
	model.Styles.TitleBar = plain(model.Styles.TitleBar)
	model.Styles.Title = plain(model.Styles.Title)
	model.Styles.DefaultFilterCharacterMatch = plain(model.Styles.DefaultFilterCharacterMatch).Underline(true)
	model.Styles.StatusBar = plain(model.Styles.StatusBar)
	model.Styles.StatusEmpty = plain(model.Styles.StatusEmpty)
	model.Styles.StatusBarActiveFilter = plain(model.Styles.StatusBarActiveFilter)
	model.Styles.StatusBarFilterCount = plain(model.Styles.StatusBarFilterCount)
	model.Styles.NoItems = plain(model.Styles.NoItems)
	model.Styles.PaginationStyle = plain(model.Styles.PaginationStyle)
	model.Styles.HelpStyle = plain(model.Styles.HelpStyle)
	model.Styles.ActivePaginationDot = plain(model.Styles.ActivePaginationDot)
	model.Styles.InactivePaginationDot = plain(model.Styles.InactivePaginationDot)
	model.Styles.ArabicPagination = plain(model.Styles.ArabicPagination)
	model.Styles.DividerDot = plain(model.Styles.DividerDot)
	model.Styles.Filter.Focused.Text = plain(model.Styles.Filter.Focused.Text)
	model.Styles.Filter.Focused.Placeholder = plain(model.Styles.Filter.Focused.Placeholder)
	model.Styles.Filter.Focused.Suggestion = plain(model.Styles.Filter.Focused.Suggestion)
	model.Styles.Filter.Focused.Prompt = plain(model.Styles.Filter.Focused.Prompt)
	model.Styles.Filter.Blurred.Text = plain(model.Styles.Filter.Blurred.Text)
	model.Styles.Filter.Blurred.Placeholder = plain(model.Styles.Filter.Blurred.Placeholder)
	model.Styles.Filter.Blurred.Suggestion = plain(model.Styles.Filter.Blurred.Suggestion)
	model.Styles.Filter.Blurred.Prompt = plain(model.Styles.Filter.Blurred.Prompt)
	model.Styles.Filter.Cursor.Color = nil
	model.Help.Styles.Ellipsis = plain(model.Help.Styles.Ellipsis)
	model.Help.Styles.ShortKey = plain(model.Help.Styles.ShortKey)
	model.Help.Styles.ShortDesc = plain(model.Help.Styles.ShortDesc)
	model.Help.Styles.ShortSeparator = plain(model.Help.Styles.ShortSeparator)
	model.Help.Styles.FullKey = plain(model.Help.Styles.FullKey)
	model.Help.Styles.FullDesc = plain(model.Help.Styles.FullDesc)
	model.Help.Styles.FullSeparator = plain(model.Help.Styles.FullSeparator)
	delegate.Styles.NormalTitle = plain(delegate.Styles.NormalTitle)
	delegate.Styles.NormalDesc = plain(delegate.Styles.NormalDesc)
	delegate.Styles.SelectedTitle = plain(delegate.Styles.SelectedTitle).Bold(true)
	delegate.Styles.SelectedDesc = plain(delegate.Styles.SelectedDesc)
	delegate.Styles.DimmedTitle = plain(delegate.Styles.DimmedTitle)
	delegate.Styles.DimmedDesc = plain(delegate.Styles.DimmedDesc)
	delegate.Styles.FilterMatch = plain(delegate.Styles.FilterMatch).Underline(true)
	model.SetDelegate(*delegate)
}
