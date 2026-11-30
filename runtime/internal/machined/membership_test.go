package machined

import (
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// An unnamed unrelated group (GID 982 on the Linux host) makes `id -nG` exit
// non-zero; membership read by ID is unaffected and names what it read.
func TestAdminMembershipIsReadByIDWithAnUnnamedGroupPresent(t *testing.T) {
	t.Parallel()
	r := &runner.Keyed{Replies: map[string]runner.KeyedReply{
		"id -nG":                {Err: errors.New("exit status 1")},
		"getent group sw-admin": runner.Stdout("sw-admin:x:983:developer\n"),
		"id -G":                 runner.Stdout("1000 982 983\n"),
	}}
	m, err := ReadAdminMembership(t.Context(), r)
	if err != nil || !m.Active() || m.GID != "983" || len(m.Members) != 1 || m.Members[0] != "developer" {
		t.Fatalf("membership=%+v err=%v", m, err)
	}
	if detail := m.Detail(); !strings.Contains(detail, "GID 983") || !strings.Contains(detail, "1000 982 983") {
		t.Fatal(detail)
	}
	if r.Count("id -nG") != 0 {
		t.Fatal("names were read")
	}
	for name, replies := range map[string]map[string]runner.KeyedReply{
		"unconfigured": {"getent group sw-admin": {Err: errors.New("exit status 2")}, "id -G": runner.Stdout("1000 982")},
		"absent":       {"getent group sw-admin": runner.Stdout("sw-admin:x:983:"), "id -G": runner.Stdout("1000 982")},
	} {
		m, err := ReadAdminMembership(t.Context(), &runner.Keyed{Replies: replies})
		if err != nil || m.Active() {
			t.Fatalf("%s: membership=%+v err=%v", name, m, err)
		}
	}
	if _, err := ReadAdminMembership(t.Context(), &runner.Keyed{Replies: map[string]runner.KeyedReply{"getent group sw-admin": runner.Stdout("sw-admin:x:983:"), "id -G": {Err: errors.New("exit status 1")}}}); err == nil {
		t.Fatal("a failed group ID read was not an observation failure")
	}
}
