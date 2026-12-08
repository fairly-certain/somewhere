package machined

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// identityHealHarness runs the composed recipe's own install_gate and
// start_check with the real replacing write over a temporary root, and
// systemctl calls recorded. The disk first holds what activation installs;
// the case then rewrites one file as an older runtime left it. The reported
// replacement is the boot's mark, which only a replacing install_gate sets.
const identityHealHarness = `import json,os,subprocess,sys,tempfile
namespace={'__name__':'identity_heal_contract'}
exec(compile(sys.stdin.read(),'composed_guest_recipe','exec'),namespace)
case=sys.argv[1]
root=tempfile.mkdtemp()
def parent(path,create=False):
    directory=os.path.dirname(root+path)
    if create:
        os.makedirs(directory,exist_ok=True)
    return os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
def read(path,mode,missing=False):
    try:
        with open(root+path,'rb') as file:
            return file.read()
    except FileNotFoundError:
        if not missing:
            raise
        return None
calls=[]
# docker.service lost its start job; memcached is disabled, the stack failed,
# mailpit's unit file does not load and podman.socket runs: only
# docker.service is to be started again.
states={'docker.service':('loaded','enabled','inactive'),'memcached.service':('loaded','disabled','inactive'),'app-stack.service':('loaded','enabled','failed'),'mailpit.service':('bad-setting','enabled','inactive'),'podman.socket':('loaded','enabled','active')}
def run(argv):
    calls.append(argv)
    if case=='failing-heal' and '--no-block' in argv:
        raise subprocess.CalledProcessError(1,argv)
    if '--property=LoadState,Requires,After' in argv and '--' in argv:
        shown=argv[argv.index('--')+1:]
        return '\n\n'.join('LoadState=loaded\nRequires='+namespace['UNIT']+'\nAfter='+namespace['UNIT'] for _ in shown)
    if '--property=LoadState' in argv:
        return 'loaded'
    if '--property=Requires' in argv or '--property=After' in argv:
        return namespace['UNIT']
    if '--property=ActiveState' in argv:
        return 'active'
    if '--property=LoadState,UnitFileState,ActiveState' in argv:
        shown=argv[argv.index('--')+1:] if '--' in argv else [argv[2]]
        blocks=[]
        for u in shown:
            loaded,enabled,active=states.get(u,('loaded','enabled','active'))
            blocks.append('LoadState='+loaded+'\nUnitFileState='+enabled+'\nActiveState='+active)
        return '\n\n'.join(blocks)
    return ''
namespace['parent'],namespace['read'],namespace['run']=parent,read,run
units=list(namespace['UNITS'])
namespace['install_gate']('program',units)
header=namespace['HEADER']
if case in ('old-unit','failing-heal'):
    # The unit as runtimes before b29aa5640 wrote it: default dependencies,
    # so it ran after basic.target and closed a cycle through sockets.target.
    with open(root+'/etc/systemd/system/'+namespace['UNIT'],'w') as file:
        file.write(header+'[Unit]\nDescription=Check Forge instance identity before guest services\nAfter=local-fs.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/python3 -I '+namespace['SCRIPT']+' --check\n')
elif case=='old-drop-in':
    with open(root+'/etc/systemd/system/docker.socket.d/30-forge-identity.conf','w') as file:
        file.write(header+'[Unit]\nRequires='+namespace['UNIT']+'\n')
calls.clear()
namespace['install_gate']('program',units)
if case!='current':
    # A retried activation finds the gate current, yet this boot was planned
    # from the old text all the same.
    namespace['install_gate']('program',units)
namespace['start_check'](units)
print(json.dumps({'replaced':read(namespace['REPLANNED'],0o600,missing=True) is not None,'calls':calls}))
`

func identityHeal(t *testing.T, scenario string) (bool, [][]string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "python3", "-I", "-c", identityHealHarness, scenario)
	command.Stdin = strings.NewReader(guestIdentityProgram)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatal("identity heal harness failed", string(output), err)
	}
	var result struct {
		Replaced bool       `json:"replaced"`
		Calls    [][]string `json:"calls"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal(string(output), err)
	}
	return result.Replaced, result.Calls
}

func callIndex(calls [][]string, want ...string) int {
	return slices.IndexFunc(calls, func(call []string) bool { return slices.Equal(call, want) })
}

// A regression of 19 November 2026: systemd plans a boot from the unit on
// disk, so a guest that still held the identity unit of an older runtime
// booted once with its ordering cycle, and systemd deleted the sockets.target
// start job to break it. Activation rewrites the unit after that plan; it
// must then queue again what the cycle could have deleted, without waiting,
// and again on a retry in the same boot, which finds the gate current. A
// unit whose file does not load is not queued, and a queueing start that
// fails (the failing-heal case) leaves the activation passing: the harness
// fails on any exception start_check raises.
func TestGuestIdentityActivationRestoresTheBootAnOldUnitPlanned(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"old-unit", "old-drop-in", "failing-heal"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			replaced, calls := identityHeal(t, scenario)
			if !replaced {
				t.Fatal("install_gate did not mark the boot as planned from replaced text")
			}
			reload := callIndex(calls, "/usr/bin/systemctl", "daemon-reload")
			check := callIndex(calls, "/usr/bin/systemctl", "start", "forge-instance-identity.service")
			heal := callIndex(calls, "/usr/bin/systemctl", "start", "--no-block", "sockets.target", "docker.service")
			if reload < 0 || check <= reload || heal <= check {
				t.Fatal("the lost starts are not queued after the reload and the active check", reload, check, heal, calls)
			}
			for _, call := range calls {
				if len(call) > 1 && call[1] == "start" && call[2] != "--no-block" && call[2] != "forge-instance-identity.service" {
					t.Error("a restoring start may wait", call)
				}
			}
		})
	}
}

func TestGuestIdentityActivationLeavesAnUnchangedBootAlone(t *testing.T) {
	t.Parallel()
	replaced, calls := identityHeal(t, "current")
	if replaced {
		t.Fatal("install_gate marked a boot whose gate text was unchanged")
	}
	for _, call := range calls {
		if slices.Contains(call, "--no-block") || slices.Contains(call, "--property=LoadState,UnitFileState,ActiveState") {
			t.Error("an unchanged gate restored starts", call)
		}
	}
	if callIndex(calls, "/usr/bin/systemctl", "start", "forge-instance-identity.service") < 0 {
		t.Error("the identity check was not started")
	}
}
