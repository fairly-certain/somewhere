package machined

import (
	"context"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// ZFS get returns the properties actually requested. Keep that native contract
// so an implementation that forgets to ask about readonly cannot pass the test
// merely because an unexpected-property parser rejects an oversized fixture.
type parentReadonlyCLI struct {
	*runner.Fake
	parent, readonly string
}

func (c parentReadonlyCLI) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	result, err := c.Fake.Run(ctx, command)
	if err != nil || command.Name != "/usr/sbin/zfs" || len(command.Args) == 0 || command.Args[0] != "get" || command.Args[len(command.Args)-1] != c.parent {
		return result, err
	}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(result.Stdout)), "\n") {
		if !strings.HasPrefix(line, "readonly\t") {
			lines = append(lines, line)
		}
	}
	if strings.Contains(strings.Join(command.Args, " "), "readonly") {
		lines = append(lines, "readonly\t"+c.readonly+"\tlocal")
	}
	result.Stdout = []byte(strings.Join(lines, "\n") + "\n")
	return result, nil
}
func TestNativeTemplateChecksWritableDestinationParentBeforeLookup(t *testing.T) {
	t.Parallel()
	for _, readonly := range []string{"off", "on"} {
		t.Run(readonly, func(t *testing.T) {
			t.Parallel()
			native, store, template, _, path := diskNativeFixture(t)
			template.Stage = "planned"
			responses := diskParentFixture(store, path, "images")
			parentCalls := len(responses)
			name, _ := templateVolumeName("", template)
			responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\nforge/images\n" + name + "\n")}}, diskVolumeFixture(store, template, RootDisk{}, template.CapacityBytes, false))
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = parentReadonlyCLI{Fake: fake, parent: "forge/images", readonly: readonly}
			observed, err := native.CreateTemplate(t.Context(), store, template)
			calls, _ := fake.Snapshot()
			if readonly == "off" {
				if err != nil || observed.GUID != template.GUID || len(calls) != parentCalls+2 {
					t.Fatal("valid parent did not reach checked destination lookup", observed, err, len(calls))
				}
			} else if err == nil || len(calls) != parentCalls {
				t.Fatal("readonly destination parent reached volume lookup/creation", err, len(calls))
			}
		})
	}
}
