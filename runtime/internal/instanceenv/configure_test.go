package instanceenv

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// The guest writer is the owner boundary for keeping existing user settings.
// Exercise its real filesystem operations and preservation of matching settings.
func TestGuestConfigurationCreatesReplaysAndPreservesExistingSettings(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("writer executes only in Linux guests")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	data := contents(Binding{Name: "instance-one", User: "developer", URLHost: "instance-one.localhost", SSHHost: "instance-one.forge.test", HostAlias: "172.31.240.1"})
	run := func(script string, args ...string) []byte {
		t.Helper()
		argv := append([]string{"-I", "-c", "__name__='filesystem_test'\n" + program + "\n" + script, home, data}, args...)
		out, err := exec.CommandContext(t.Context(), "python3", argv...).CombinedOutput()
		if err != nil {
			t.Fatalf("guest writer: %v %s", err, out)
		}
		return out
	}
	out := run("print(json.dumps(configure(sys.argv[1],sys.argv[2].encode())))")
	var first Receipt
	if err := json.Unmarshal(out, &first); err != nil || !first.Created {
		t.Fatal(string(out), err)
	}
	path := filepath.Join(home, ".config", "somewhere", "machine.env")
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != data {
		t.Fatal(string(raw), err)
	}
	// Provisioning adds the links; a later configuration keeps them.
	extra := data + "SOMEWHERE_NETWORK_MODE=\"forward\"\nFORGE_FE_URL=\"http://instance-one.localhost:30000/\"\nFORGE_MIS_URL=\"http://instance-one.localhost:8080/mis/\"\n"
	if err := os.WriteFile(path, []byte(extra), 0o600); err != nil {
		t.Fatal(err)
	}
	out = run(`synced=[]
original_sync=os.fsync
def tracked_sync(fd):
 info=os.fstat(fd);synced.append((info.st_dev,info.st_ino));original_sync(fd)
os.fsync=tracked_sync
result=configure(sys.argv[1],sys.argv[2].encode())
for path in (sys.argv[1]+'/.config/somewhere/machine.env',sys.argv[1]+'/.config/somewhere'):
 info=os.stat(path);assert (info.st_dev,info.st_ino) in synced,'retry acknowledged before syncing retained settings'
print(json.dumps(result))`)
	var second Receipt
	if err := json.Unmarshal(out, &second); err != nil || second.Created || first.CoreSHA256 != second.CoreSHA256 || first.FileSHA256 == second.FileSHA256 {
		t.Fatal(string(out), err)
	}
	raw, err = os.ReadFile(path)
	if err != nil || string(raw) != extra {
		t.Fatal("matching provisioning fields were changed", err)
	}
}

func TestGuestConfigurationRefusesConflictsAndUnsafeFilesystemObjects(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("writer executes only in Linux guests")
	}
	for _, kind := range []string{"conflict", "duplicate", "file symlink", "directory symlink", "hard link", "readable by others", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			if err := os.Chmod(home, 0o700); err != nil {
				t.Fatal(err)
			}
			data := contents(Binding{Name: "one", User: "developer", URLHost: "one.localhost", SSHHost: "one.forge.test", HostAlias: "172.31.240.1"})
			script := `h=sys.argv[1];data=sys.argv[2].encode();kind=sys.argv[3]
os.mkdir(h+'/.config',0o700);os.mkdir(h+'/.config/somewhere',0o700)
p=h+'/.config/somewhere/machine.env';outside=h+'/outside'
with open(outside,'wb') as f:f.write(b'preserve outside')
os.chmod(outside,0o600)
if kind=='file symlink':os.symlink(outside,p)
elif kind=='directory symlink':
 os.rmdir(h+'/.config/somewhere');os.mkdir(h+'/other',0o700);os.symlink(h+'/other',h+'/.config/somewhere')
elif kind=='hard link':os.link(outside,p)
elif kind=='fifo':os.mkfifo(p,0o600)
else:
 with open(p,'wb') as f:f.write(data.replace(b'one.forge.test',b'foreign.forge.test') if kind=='conflict' else data+b'SOMEWHERE_MACHINE="foreign"\n' if kind=='duplicate' else data)
 os.chmod(p,0o644 if kind=='readable by others' else 0o600)
before=os.lstat(p) if os.path.lexists(p) else None
saved=open(p,'rb').read() if before and stat.S_ISREG(before.st_mode) else None
try:configure(h,data)
except (OSError,ValueError):pass
else:raise AssertionError('accepted unsafe or conflicting instance settings')
assert open(outside,'rb').read()==b'preserve outside'
if before:assert os.lstat(p).st_ino==before.st_ino
if saved is not None:assert open(p,'rb').read()==saved
`
			out, err := exec.CommandContext(t.Context(), "python3", "-I", "-c", "__name__='filesystem_test'\n"+program+"\n"+script, home, data, kind).CombinedOutput()
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}
