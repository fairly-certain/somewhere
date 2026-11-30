package workvpn

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type enrolRunner struct {
	state  TailnetState
	logins int
}

func (r *enrolRunner) Replace(runner.Command) error { return errors.New("unexpected replace") }
func (r *enrolRunner) Run(_ context.Context, c runner.Command) (runner.Result, error) {
	switch c.Args[0] {
	case "set":
		return runner.Result{}, nil
	case "up":
		r.logins++
		r.state.BackendState = "NeedsLogin"
		r.state.AuthURL = "https://login.example.test/current-request"
		return runner.Result{}, errors.New("waiting for login")
	case "status":
		data, err := json.Marshal(r.state)
		return runner.Result{Stdout: data}, err
	default:
		return runner.Result{}, errors.New("unexpected command")
	}
}

func TestEnrolmentKeepsOnePendingRequestAndPreservesExistingLogin(t *testing.T) {
	for _, initial := range []TailnetState{{BackendState: "NeedsLogin"}, {BackendState: "NeedsLogin", AuthURL: "https://login.example.test/existing-request"}, {BackendState: "Running"}} {
		t.Run(initial.BackendState+initial.AuthURL, func(t *testing.T) {
			r := &enrolRunner{state: initial}
			first, err := EnsureTailnet(context.Background(), r, validConfig())
			if err != nil {
				t.Fatal(err)
			}
			second, err := EnsureTailnet(context.Background(), r, validConfig())
			if err != nil {
				t.Fatal(err)
			}
			expected := 0
			if initial.BackendState != "Running" && initial.AuthURL == "" {
				expected = 1
			}
			if r.logins != expected || first.AuthURL != second.AuthURL || first.BackendState != second.BackendState {
				t.Fatal("repeated setup replaced a live login or a pending enrolment request")
			}
			if initial.AuthURL != "" && first.AuthURL != initial.AuthURL {
				t.Fatal("setup replaced the outstanding login link")
			}
		})
	}
}
