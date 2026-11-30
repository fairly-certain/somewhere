package cli

import (
	"strings"
	"testing"
)

func TestConnectRejectsMalformedPortsAndWake(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"connect", "8899"}, "sw connect needs the SSH destination of the host that runs int-8899"},
		{[]string{"connect", "int-8899", "--host", "lab", "--port", "abc"}, `SW_CONNECT_PORT_INVALID: --port "abc" is not local:guest`},
		{[]string{"connect", "int-8899", "--host", "lab", "--port", "1:x"}, "SW_CONNECT_PORT_INVALID"},
		{[]string{"connect", "int-8899", "--host", "lab", "--wake", "--action", "status"}, "SW_CONNECT_WAKE_INVALID"},
	} {
		_, _, err := execute(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: err=%v want %q", tc.args, err, tc.want)
		}
	}
}
