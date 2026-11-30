package machined

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func accountNSSReplies(identity HostIdentity, userPresent, groupPresent bool) []runner.FakeResult {
	absent := runner.FakeResult{Result: runner.Result{ExitCode: 2}, Err: errors.New("not found")}
	user := fmt.Sprintf("%s:x:%d:%d:%s:/nonexistent:/usr/sbin/nologin", identity.Name, identity.UID, identity.GID, identityMarker(identity))
	group := fmt.Sprintf("%s:x:%d:", identity.Name, identity.GID)
	replies := []runner.FakeResult{}
	if userPresent {
		replies = append(replies, networkReplies(user+"\n")...)
	} else {
		replies = append(replies, absent)
	}
	if groupPresent {
		replies = append(replies, networkReplies(group+"\n")...)
	} else {
		replies = append(replies, absent)
	}
	if userPresent {
		replies = append(replies, networkReplies(user+"\n", group+"\n", user+"\n", group+"\n", strconv.FormatUint(uint64(identity.GID), 10)+"\n")...)
		replies = append(replies, networkReplies(identity.Name+":!:20600:0:99999:7:::\n")...)
	} else {
		replies = append(replies, absent)
	}
	if groupPresent {
		replies = append(replies, networkReplies(identity.Name+":!::\n")...)
	} else {
		replies = append(replies, absent)
	}
	users, groups := "root:x:0:0:root:/root:/bin/bash\n", "root:x:0:\n"
	if userPresent {
		users += user + "\n"
	}
	if groupPresent {
		groups += group + "\n"
	}
	return append(replies, networkReplies(users, groups)...)
}

func TestNativeAccountCleanupKeepsPartialGroupAndUsesOnlyNonforcedNames(t *testing.T) {
	t.Parallel()
	identity := HostIdentity{MachineID: strings.Repeat("a", 32), Name: "forge-vm-" + strings.Repeat("a", 16), UID: 290001, GID: 290002, Stage: "ready"}
	replies := accountNSSReplies(identity, true, true)
	replies = append(replies, accountNSSReplies(identity, true, true)...)
	replies = append(replies, runner.FakeResult{Err: errors.New("lost deletion reply")})
	fake := &runner.Fake{Responses: replies}
	native := nativeIdentities{runner: fake, directory: t.TempDir()}
	reviewed, err := native.reviewAccountRecords(t.Context(), identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := native.removeAccountRecords(t.Context(), identity, reviewed); err == nil {
		t.Fatal("lost deletion reply reported success")
	}
	// The user is gone but its original empty private group remains. Replay
	// must keep the captured authority and perform only the remaining deletion.
	replies = accountNSSReplies(identity, false, true)
	replies = append(replies, accountNSSReplies(identity, false, true)...)
	replies = append(replies, runner.FakeResult{})
	replies = append(replies, accountNSSReplies(identity, false, false)...)
	fake = &runner.Fake{Responses: replies}
	native.runner = fake
	if err := native.removeAccountRecords(t.Context(), identity, reviewed); err != nil {
		t.Fatal("partial group cleanup could not resume", err)
	}
	calls, _ := fake.Snapshot()
	effects := []runner.Command{}
	for _, call := range calls {
		if call.Name != "/usr/bin/getent" && call.Name != "/usr/bin/id" {
			effects = append(effects, call)
		}
	}
	if len(effects) != 1 || effects[0].Name != "/usr/sbin/groupdel" || !reflect.DeepEqual(effects[0].Args, []string{"--", identity.Name}) {
		t.Fatal("replay changed user or used force/home deletion", effects)
	}
}

func TestNativeAccountCleanupRefusesAliasesMembershipAndChangedShadow(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"uid-alias", "primary-group-user", "group-alias", "supplementary-membership", "password", "shadow-change-after-review"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			identity := HostIdentity{MachineID: strings.Repeat("a", 32), Name: "forge-vm-" + strings.Repeat("a", 16), UID: 290001, GID: 290002, Stage: "ready"}
			initial := accountNSSReplies(identity, true, true)
			original := &runner.Fake{Responses: initial}
			native := nativeIdentities{runner: original, directory: t.TempDir()}
			reviewed, err := native.reviewAccountRecords(t.Context(), identity)
			if err != nil {
				t.Fatal(err)
			}
			current := accountNSSReplies(identity, true, true)
			switch scenario {
			case "uid-alias":
				current[len(current)-2].Result.Stdout = append(current[len(current)-2].Result.Stdout, []byte("other:x:290001:290003:foreign:/home/other:/bin/bash\n")...)
			case "primary-group-user":
				current[len(current)-2].Result.Stdout = append(current[len(current)-2].Result.Stdout, []byte("other:x:290004:290002:foreign:/home/other:/bin/bash\n")...)
			case "group-alias":
				current[len(current)-1].Result.Stdout = append(current[len(current)-1].Result.Stdout, []byte("alias:x:290002:\n")...)
			case "supplementary-membership":
				current[len(current)-1].Result.Stdout = append(current[len(current)-1].Result.Stdout, []byte("other:x:290005:"+identity.Name+"\n")...)
			case "password":
				current[7].Result.Stdout = []byte(identity.Name + ":not-a-locked-marker:20600:0:99999:7:::\n")
			case "shadow-change-after-review":
				current[7].Result.Stdout = []byte(identity.Name + ":!:20601:0:99999:7:::\n")
			}
			fake := &runner.Fake{Responses: current}
			native.runner = fake
			if err := native.removeAccountRecords(t.Context(), identity, reviewed); err == nil {
				t.Fatal("changed or shared account admitted")
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Name != "/usr/bin/getent" && call.Name != "/usr/bin/id" {
					t.Fatal("refusal mutated NSS", call)
				}
			}
		})
	}
}
