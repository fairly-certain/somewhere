package hostprereq

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Real shell execution owns transaction parsing and effect ordering. APT/dpkg
// are declared host components. No package manager or privilege command runs.
func TestPrerequisiteTransactionsPreserveExistingHostSoftware(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Ubuntu host package preparation")
	}
	for _, tc := range []struct {
		name         string
		apply, check bool
		want         string
		success      bool
	}{
		{name: "safe review", want: "Review complete", success: true},
		{name: "safe apply", apply: true, want: "Package prerequisites installed", success: true},
		{name: "missing check", check: true, want: "Package prerequisites missing"},
		{name: "upgrade", apply: true, want: "refusing an upgrade"},
		{name: "remove", apply: true, want: "removes packages"},
		{name: "configure existing", apply: true, want: "configure packages outside"},
		{name: "protected", apply: true, want: "protected package"},
		{name: "selection drift", apply: true, want: "selection changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			state := filepath.Join(dir, "state")
			for _, path := range []string{bin, state} {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			scripts := map[string]string{
				"uname": "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo x86_64;; *) exit 98;; esac\n",
				"cat":   "#!/bin/sh\nif [ \"$1\" = /etc/os-release ]; then printf 'ID=ubuntu\\nVERSION_ID=\"24.04\"\\n'; else exec /bin/cat \"$@\"; fi\n",
				"dpkg-query": `#!/bin/bash
pkg="${@: -1}"
case "$pkg" in
 dnsmasq-base) [[ -f "$SOMEWHERE_PREREQ_TEST_STATE/applied" ]] || exit 1; printf 'installed\t1.2.0\n' ;;
 libfixture) [[ -f "$SOMEWHERE_PREREQ_TEST_STATE/applied" ]] || exit 1; printf 'installed\t2.1\n' ;;
 *) printf 'installed\t1.0\n' ;;
esac
`,
				"apt-cache": "#!/bin/sh\nprintf '  Installed: (none)\\n  Candidate: 1.2.0\\n'\n",
				"sudo":      "#!/bin/sh\nprintf 'sudo %s\\n' \"$*\" >> \"$SOMEWHERE_PREREQ_TEST_STATE/calls\"\n[ \"$1\" = -v ] && exit 0\n[ \"$1\" = -n ] || exit 98\nshift\nexec \"$@\"\n",
				"apt-get": `#!/bin/bash
printf 'apt-get %s\n' "$*" >> "$SOMEWHERE_PREREQ_TEST_STATE/calls"
[[ " $* " == *' install '* ]] || exit 98
if [[ " $* " != *' --simulate '* ]]; then
 [[ " $* " == *' dnsmasq-base=1.2.0 '* && " $* " == *' libfixture=2.1 '* ]] || exit 97
 touch "$SOMEWHERE_PREREQ_TEST_STATE/applied"
 exit 0
fi
count=0
[[ ! -f "$SOMEWHERE_PREREQ_TEST_STATE/count" ]] || read -r count < "$SOMEWHERE_PREREQ_TEST_STATE/count"
count=$((count+1)); printf '%s\n' "$count" > "$SOMEWHERE_PREREQ_TEST_STATE/count"
case "$SOMEWHERE_PREREQ_TEST_SCENARIO" in
 'configure existing') echo 'Inst dnsmasq-base (1.2.0 Ubuntu:24.04 [amd64])'; echo 'Conf libold (1.0 Ubuntu:24.04 [amd64])'; exit 0 ;;
 upgrade) echo 'Inst libold [1.0] (2.0 Ubuntu:24.04 [amd64])'; exit 0 ;;
 remove) echo 'Remv qemu-system-x86 [1.0]'; exit 0 ;;
 protected) echo 'Inst linux-image-unsafe (1.0 Ubuntu:24.04 [amd64])'; exit 0 ;;
esac
echo 'Inst dnsmasq-base (1.2.0 Ubuntu:24.04 [amd64])'
version=2.1
if [[ "$SOMEWHERE_PREREQ_TEST_SCENARIO" = 'selection drift' && "$count" -gt 1 ]]; then version=2.2; fi
printf 'Inst libfixture (%s Ubuntu:24.04 [amd64])\n' "$version"
echo 'Conf dnsmasq-base (1.2.0 Ubuntu:24.04 [amd64])'
printf 'Conf libfixture (%s Ubuntu:24.04 [amd64])\n' "$version"
`,
			}
			for name, data := range scripts {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(data), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("SOMEWHERE_PREREQ_TEST_STATE", state)
			t.Setenv("SOMEWHERE_PREREQ_TEST_SCENARIO", tc.name)
			var output bytes.Buffer
			err := Run(context.Background(), runner.ExecRunner{}, tc.apply, tc.check, nil, &output, &output)
			if (err == nil) != tc.success || !strings.Contains(output.String(), tc.want) {
				t.Fatalf("err=%v output=%s", err, output.String())
			}
			_, applied := os.Stat(filepath.Join(state, "applied"))
			if (applied == nil) != (tc.name == "safe apply") {
				t.Fatalf("unexpected installation effect: %v; %s", applied, output.String())
			}
			calls, _ := os.ReadFile(filepath.Join(state, "calls"))
			if !tc.apply || !tc.success {
				if strings.Contains(string(calls), "sudo ") {
					t.Fatalf("requested privilege before accepting transaction: %s", calls)
				}
			}
			if tc.name == "safe apply" {
				result := Check(t.Context(), runner.ExecRunner{})
				if !result.Ready {
					t.Fatal(result.Detail)
				}
			}
		})
	}
}
