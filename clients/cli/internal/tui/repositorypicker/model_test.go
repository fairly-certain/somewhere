package repositorypicker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func pickerTargets() []Repository {
	return []Repository{
		{Repository: "backends/services/trigger-service", Category: "service", Branch: "INT-8920", Path: "/stack/backends/services/trigger-service"},
		{Repository: "frontends/frontend", Category: "frontend", Branch: "INT-8920", Path: "/stack/frontends/frontend", Dirty: true, ServiceURL: "http://int-8920.forge.test:30000/"},
	}
}

func newTestModel() Model {
	return New(Options{Machine: "int-8920", Targets: pickerTargets(), Editors: []string{"code", "zed", "idea"}, Editor: "code", Action: "editor", NoColor: true})
}

func press(value string) tea.KeyPressMsg {
	switch value {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	default:
		runes := []rune(value)
		return tea.KeyPressMsg{Code: runes[0], Text: value}
	}
}

func updateModel(t *testing.T, model Model, message tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	updated, command := model.Update(message)
	result, ok := updated.(Model)
	if !ok {
		t.Fatalf("updated model type = %T", updated)
	}
	return result, command
}

func TestPickerStartsLiveFuzzyFiltering(t *testing.T) {
	model := newTestModel()
	model, command := updateModel(t, model, press("t"))
	if model.list.FilterState() != list.Filtering || model.list.FilterValue() != "t" {
		t.Fatalf("state=%v filter=%q", model.list.FilterState(), model.list.FilterValue())
	}
	if command == nil {
		t.Fatal("filter update did not schedule fuzzy matching")
	}
}

func TestPickerFuzzyFilterProducesHighlightIndexes(t *testing.T) {
	model := newTestModel()
	ranks := model.list.Filter("trigger", []string{
		"backends/services/trigger-service service INT-8920",
		"frontends/frontend frontend INT-8920",
	})
	if len(ranks) != 1 || ranks[0].Index != 0 || len(ranks[0].MatchedIndexes) != len("trigger") {
		t.Fatalf("ranks=%+v", ranks)
	}
}

func TestPickerEditorActionAndAllKeys(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, press("e"))
	if model.editors[model.editor] != "zed" {
		t.Fatalf("editor=%s", model.editors[model.editor])
	}
	model, _ = updateModel(t, model, press("a"))
	if model.actions[model.action] != "terminal" {
		t.Fatalf("action=%s", model.actions[model.action])
	}
	model, command := updateModel(t, model, press("."))
	if command == nil || !model.result.All || model.result.Editor != "zed" || model.result.Action != "terminal" {
		t.Fatalf("result=%+v command=%v", model.result, command)
	}
}

func TestPickerDefaultsToFirstRepository(t *testing.T) {
	model := newTestModel()
	selected, ok := model.list.SelectedItem().(repositoryItem)
	if !ok || selected.all || selected.target.Repository != "backends/services/trigger-service" {
		t.Fatalf("selected=%+v ok=%t", selected, ok)
	}
}

func TestPickerNavigationHelpAndPaginationKeys(t *testing.T) {
	model := newTestModel()
	for _, stroke := range []string{"j", "k", "down", "up"} {
		before := model.list.GlobalIndex()
		model, _ = updateModel(t, model, press(stroke))
		if stroke == "j" || stroke == "down" {
			if model.list.GlobalIndex() == before {
				t.Fatalf("%s did not move selection", stroke)
			}
		} else if model.list.GlobalIndex() != 1 {
			t.Fatalf("%s selection=%d, want 1", stroke, model.list.GlobalIndex())
		}
	}

	model, _ = updateModel(t, model, press("?"))
	if !model.list.Help.ShowAll {
		t.Fatal("? did not expand help")
	}
	model, _ = updateModel(t, model, press("?"))
	if model.list.Help.ShowAll {
		t.Fatal("second ? did not collapse help")
	}

	targets := make([]Repository, 40)
	for index := range targets {
		targets[index] = Repository{Repository: fmt.Sprintf("backends/services/service-%02d", index), Category: "service"}
	}
	model = New(Options{Machine: "int-8920", Targets: targets, Editors: []string{"code"}, Editor: "code", Action: "editor", NoColor: true})
	model, _ = updateModel(t, model, tea.WindowSizeMsg{Width: 60, Height: 12})
	if model.list.Paginator.TotalPages < 2 {
		t.Fatalf("total pages=%d", model.list.Paginator.TotalPages)
	}
	model, _ = updateModel(t, model, press("pgdown"))
	if model.list.Paginator.Page != 1 {
		t.Fatalf("page=%d, want 1", model.list.Paginator.Page)
	}
}

func TestPickerEscapeClearsFilterThenCancels(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, press("t"))
	model, _ = updateModel(t, model, press("esc"))
	if model.result.Cancelled || model.list.FilterValue() != "" {
		t.Fatalf("result=%+v filter=%q", model.result, model.list.FilterValue())
	}
	model, command := updateModel(t, model, press("esc"))
	if command == nil || !model.result.Cancelled {
		t.Fatalf("result=%+v command=%v", model.result, command)
	}

	for _, stroke := range []string{"q", "ctrl+c"} {
		model = newTestModel()
		model, command = updateModel(t, model, press(stroke))
		if command == nil || !model.result.Cancelled {
			t.Fatalf("%s result=%+v command=%v", stroke, model.result, command)
		}
	}
}

func TestPickerSelectResizeCancelAndMetadata(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, tea.WindowSizeMsg{Width: 120, Height: 36})
	if model.list.Width() != 120 || model.list.Height() != 36 {
		t.Fatalf("size=%dx%d", model.list.Width(), model.list.Height())
	}
	updated := pickerTargets()
	updated[0].Dirty = true
	model.loading = true
	model, _ = updateModel(t, model, metadataMsg{targets: updated})
	if model.loading || !model.targets[0].Dirty {
		t.Fatalf("loading=%t targets=%+v", model.loading, model.targets)
	}
	model.list.Select(1)
	model, command := updateModel(t, model, press("enter"))
	if command == nil || model.result.Repository != "backends/services/trigger-service" || model.result.All {
		t.Fatalf("result=%+v", model.result)
	}
	model = newTestModel()
	model, command = updateModel(t, model, press("q"))
	if command == nil || !model.result.Cancelled {
		t.Fatalf("result=%+v", model.result)
	}
}

func TestPickerReappliesActiveFilterAfterMetadata(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, press("t"))
	model.loading = true
	updated := pickerTargets()
	updated[0].Dirty = true
	model, command := updateModel(t, model, metadataMsg{targets: updated})
	if command == nil || model.list.FilterValue() != "t" || model.list.FilterState() != list.Filtering {
		t.Fatalf("command=%v filter=%q state=%v", command, model.list.FilterValue(), model.list.FilterState())
	}
}

func TestPickerReportsMetadataErrorWithoutExiting(t *testing.T) {
	model := newTestModel()
	model.loading = true
	model, command := updateModel(t, model, metadataMsg{err: errors.New("git unavailable")})
	if model.loading || command == nil || model.result.Cancelled {
		t.Fatalf("loading=%t command=%v result=%+v", model.loading, command, model.result)
	}
}

func TestPickerRenderGoldenShape(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, tea.WindowSizeMsg{Width: 88, Height: 20})
	view := ansi.Strip(model.View().Content)
	for _, expected := range []string{
		"Open repository — int-8920 • editor: code • action: editor",
		"Entire stack",
		"backends/services/trigger-service",
		"service • INT-8920 • clean",
		"frontends/frontend",
		"frontend • INT-8920 • modified",
		"e editor",
		"a action",
	} {
		if !strings.Contains(view, expected) {
			t.Fatalf("render omitted %q:\n%s", expected, view)
		}
	}
}

func TestPickerNoColorRemovesPaletteSequences(t *testing.T) {
	model := newTestModel()
	model, _ = updateModel(t, model, tea.WindowSizeMsg{Width: 88, Height: 20})
	view := model.View().Content
	for _, sequence := range []string{"\x1b[38;", "\x1b[48;", "\x1b[58;"} {
		if strings.Contains(view, sequence) {
			t.Fatalf("no-color render contains %q: %q", sequence, view)
		}
	}
}

func TestPickerMetadataLoaderCommand(t *testing.T) {
	model := New(Options{
		Context: context.Background(), Machine: "int-8920", Targets: pickerTargets(), Editors: []string{"code"}, Editor: "code", Action: "editor",
		LoadMetadata: func(_ context.Context, targets []Repository) ([]Repository, error) {
			targets[0].Branch = "loaded"
			return targets, nil
		},
	})
	command := model.Init()
	if command == nil {
		t.Fatal("metadata loader did not schedule work")
	}
	// tea.Batch returns a batch message; execute its commands until metadata arrives.
	batch, ok := command().(tea.BatchMsg)
	if !ok {
		t.Fatalf("init message type = %T", command())
	}
	found := false
	for _, child := range batch {
		message := child()
		if loaded, ok := message.(metadataMsg); ok {
			found = loaded.err == nil && loaded.targets[0].Branch == "loaded"
		}
	}
	if !found {
		t.Fatal("metadata loader result was not returned")
	}
}

func TestPickerPutsRepositoriesWithWorkFirstOnceMetadataArrives(t *testing.T) {
	clean := func(name string) Repository {
		return Repository{Repository: name, Category: "service", Path: "/stack/" + name}
	}
	targets := []Repository{clean("backends/alliance"), clean("services/api"), clean("frontends/frontend")}
	model := New(Options{Machine: "int-8899", Targets: targets, Editors: []string{"code"}, Editor: "code", Action: "editor", NoColor: true, LoadMetadata: func(context.Context, []Repository) ([]Repository, error) { return nil, nil }})
	loaded := []Repository{clean("backends/alliance"), clean("services/api"), clean("frontends/frontend")}
	loaded[0].Branch, loaded[1].Branch, loaded[2].Branch = "master", "INT-8899", "master"
	loaded[2].Dirty = true
	model, _ = updateModel(t, model, metadataMsg{targets: loaded})
	var order []string
	for _, target := range model.targets {
		order = append(order, target.Repository)
	}
	if strings.Join(order, ",") != "services/api,frontends/frontend,backends/alliance" {
		t.Fatalf("order=%v", order)
	}
	if model.selectedRepository() != "services/api" {
		t.Fatalf("untouched cursor should land on the first repository with work, got %q", model.selectedRepository())
	}

	// A person who already moved keeps their choice.
	model = New(Options{Machine: "int-8899", Targets: targets, Editors: []string{"code"}, Editor: "code", Action: "editor", NoColor: true})
	model, _ = updateModel(t, model, press("down"))
	chosen := model.selectedRepository()
	model, _ = updateModel(t, model, metadataMsg{targets: loaded})
	if model.selectedRepository() != chosen {
		t.Fatalf("cursor moved from %q to %q", chosen, model.selectedRepository())
	}
}
