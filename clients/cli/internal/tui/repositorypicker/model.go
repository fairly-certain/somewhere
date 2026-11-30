package repositorypicker

import (
	"context"
	"fmt"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
)

const (
	defaultWidth  = 100
	defaultHeight = 28
)

type MetadataLoader func(context.Context, []Repository) ([]Repository, error)

type Options struct {
	Context      context.Context
	Machine      string
	Targets      []Repository
	Editors      []string
	Editor       string
	Action       string
	NoColor      bool
	LoadMetadata MetadataLoader
}

type Result struct {
	Repository string
	Editor     string
	Action     string
	All        bool
	Cancelled  bool
}

type metadataMsg struct {
	targets []Repository
	err     error
}

type Model struct {
	list     list.Model
	machine  string
	targets  []Repository
	editors  []string
	editor   int
	actions  []string
	action   int
	keys     keyMap
	result   Result
	metadata MetadataLoader
	context  context.Context
	loading  bool
}

func New(options Options) Model {
	if options.Context == nil {
		options.Context = context.Background()
	}
	editors := append([]string(nil), options.Editors...)
	if len(editors) == 0 {
		editors = []string{"code"}
	}
	actions := ActionNames()
	delegate := list.NewDefaultDelegate()
	delegate.SetSpacing(0)
	items := repositoryItems(options.Targets)
	l := list.New(items, delegate, defaultWidth, defaultHeight)
	if len(options.Targets) > 0 {
		// The stack-wide action stays visible, but selecting a repository by
		// default avoids opening dozens of projects with an accidental Enter.
		l.Select(1)
	}
	l.SetStatusBarItemName("repository", "repositories")
	l.Filter = list.DefaultFilter
	l.InfiniteScrolling = true
	l.DisableQuitKeybindings()
	keys := defaultKeys()
	l.AdditionalShortHelpKeys = func() []key.Binding { return []key.Binding{keys.Editor, keys.Action, keys.All} }
	l.AdditionalFullHelpKeys = func() []key.Binding { return []key.Binding{keys.Editor, keys.Action, keys.All} }
	model := Model{
		list: l, machine: options.Machine, targets: append([]Repository(nil), options.Targets...), editors: editors,
		actions: actions, keys: keys, metadata: options.LoadMetadata, context: options.Context, loading: options.LoadMetadata != nil,
	}
	model.editor = indexOf(editors, options.Editor)
	model.action = indexOf(actions, options.Action)
	model.updateTitle()
	if options.NoColor {
		applyNoColor(&model.list, &delegate)
	}
	return model
}

func repositoryItems(targets []Repository) []list.Item {
	values := makeItems(targets)
	items := make([]list.Item, len(values))
	for index := range values {
		items[index] = values[index]
	}
	return items
}

func indexOf(values []string, value string) int {
	for index, candidate := range values {
		if candidate == value {
			return index
		}
	}
	return 0
}

func (m *Model) updateTitle() {
	loading := ""
	if m.loading {
		loading = " • loading metadata"
	}
	m.list.Title = fmt.Sprintf("Open repository — %s • editor: %s • action: %s%s", m.machine, m.editors[m.editor], m.actions[m.action], loading)
}

func (m Model) Init() tea.Cmd {
	commands := make([]tea.Cmd, 0, 2)
	if m.metadata != nil {
		commands = append(commands, m.list.StartSpinner())
		targets := append([]Repository(nil), m.targets...)
		loader := m.metadata
		ctx := m.context
		commands = append(commands, func() tea.Msg {
			updated, err := loader(ctx, targets)
			return metadataMsg{targets: updated, err: err}
		})
	}
	if len(commands) == 0 {
		return nil
	}
	return tea.Batch(commands...)
}

func (m Model) Result() Result { return m.result }
