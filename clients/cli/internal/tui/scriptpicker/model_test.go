package scriptpicker

import (
	"strings"
	"testing"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func testModel() Model {
	return New(Options{Machine: "int-8920", Repository: "frontends/frontend", NoColor: true, Scripts: []Script{{Name: "build", Command: "vite build"}, {Name: "dev", Command: "vite"}}})
}

func update(t *testing.T, model Model, message tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	updated, command := model.Update(message)
	result, ok := updated.(Model)
	if !ok {
		t.Fatalf("model type=%T", updated)
	}
	return result, command
}

func key(value string) tea.KeyPressMsg {
	if value == "enter" {
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	}
	return tea.KeyPressMsg{Code: []rune(value)[0], Text: value}
}

func TestScriptPickerFiltersAndSelects(t *testing.T) {
	model := testModel()
	model, command := update(t, model, key("d"))
	if command == nil || model.list.FilterState() != list.Filtering || model.list.FilterValue() != "d" {
		t.Fatalf("filter=%q state=%v", model.list.FilterValue(), model.list.FilterState())
	}
	model.list.SetFilterText("dev")
	model.list.SetFilterState(list.FilterApplied)
	model, command = update(t, model, key("enter"))
	if command == nil || model.result.Script != "dev" {
		t.Fatalf("result=%+v", model.result)
	}
}

func TestScriptPickerCancelsAndResizes(t *testing.T) {
	model := testModel()
	model, _ = update(t, model, tea.WindowSizeMsg{Width: 20, Height: 5})
	if model.list.Width() != 40 || model.list.Height() != 12 {
		t.Fatalf("size=%dx%d", model.list.Width(), model.list.Height())
	}
	model, command := update(t, model, key("q"))
	if command == nil || !model.result.Cancelled {
		t.Fatalf("result=%+v", model.result)
	}
}

func TestScriptPickerRender(t *testing.T) {
	raw := testModel().View().Content
	view := ansi.Strip(raw)
	for _, expected := range []string{"Run package script — int-8920 • frontends/frontend", "build", "vite build", "dev"} {
		if !strings.Contains(view, expected) {
			t.Fatalf("missing %q:\n%s", expected, view)
		}
	}
	for _, sequence := range []string{"\x1b[38;", "\x1b[48;", "\x1b[58;"} {
		if strings.Contains(raw, sequence) {
			t.Fatalf("no-color render contains %q", sequence)
		}
	}
}
