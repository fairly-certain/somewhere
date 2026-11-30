package corpnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestUnreachable(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")}
	if !Unreachable(fmt.Errorf("get: %w", dial)) || !Unreachable(&net.DNSError{Name: "jenkins"}) {
		t.Fatal("dial and DNS failures are network failures")
	}
	if Unreachable(context.Canceled) || Unreachable(errors.New("HTTP 500")) {
		t.Fatal("cancellation and server errors are not")
	}
	if !strings.HasPrefix(Hint("GitLab"), "GitLab is reachable only on the company network") {
		t.Fatal(Hint("GitLab"))
	}
}
