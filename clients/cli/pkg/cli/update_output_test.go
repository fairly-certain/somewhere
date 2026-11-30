package cli

import (
	"bytes"
	"testing"
)

// TestUpdateAndRollbackOutputInEveryFormat pins what update --check, update,
// update --from and rollback print as text, quiet, JSON and YAML.
func TestUpdateAndRollbackOutputInEveryFormat(t *testing.T) {
	cases := []struct {
		args                    []string
		text, quiet, json, yaml string
	}{
		{[]string{"update", "--check"}, "Somewhere v1.1.0 is available (current: v1.0.0)\n", "v1.1.0\n",
			"{\n  \"current\": \"v1.0.0\",\n  \"available\": \"v1.1.0\",\n  \"update_available\": true\n}\n",
			"current: v1.0.0\navailable: v1.1.0\nupdate_available: true\n"},
		{[]string{"update", "--version", "v1.1.0"}, "Installed Somewhere v1.1.0 at /tmp/forge\n", "v1.1.0\n",
			"{\n  \"version\": \"v1.1.0\",\n  \"active_path\": \"/tmp/forge\"\n}\n",
			"version: v1.1.0\nactive_path: /tmp/forge\n"},
		{[]string{"update", "--from", "dist"}, "Installed Somewhere dev-20261011T120000Z-2ca1af9 at /home/dev/.local/bin/forge\n", "dev-20261011T120000Z-2ca1af9\n",
			"{\n  \"version\": \"dev-20261011T120000Z-2ca1af9\",\n  \"active_path\": \"/home/dev/.local/bin/forge\"\n}\n",
			"version: dev-20261011T120000Z-2ca1af9\nactive_path: /home/dev/.local/bin/forge\n"},
		{[]string{"rollback"}, "Rolled back to Somewhere v1.0.0\n", "v1.0.0\n",
			"{\n  \"version\": \"v1.0.0\",\n  \"active_path\": \"/tmp/forge\"\n}\n",
			"version: v1.0.0\nactive_path: /tmp/forge\n"},
	}
	for _, test := range cases {
		for format, want := range map[string]string{"table": test.text, "quiet": test.quiet, "json": test.json, "yaml": test.yaml} {
			t.Run(test.args[0]+" "+format, func(t *testing.T) {
				var stdout bytes.Buffer
				command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: &fakeUpdater{}})
				command.SetArgs(append(append([]string{}, test.args...), "--output", format))
				if err := command.Execute(); err != nil {
					t.Fatal(err)
				}
				if stdout.String() != want {
					t.Fatalf("%v -o %s:\n got %q\nwant %q", test.args, format, stdout.String(), want)
				}
			})
		}
	}
}
