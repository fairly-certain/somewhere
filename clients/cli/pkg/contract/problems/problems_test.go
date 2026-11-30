package problems

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestDetailKeepsTheCodeAndHintOutOfTheMessage(t *testing.T) {
	err := fmt.Errorf("read GitLab pipelines: %w", clierror.New("SW_GITLAB_AUTH_REQUIRED", "GITLAB_ACCESS_TOKEN is required").
		WithHint("export a read_api token as GITLAB_ACCESS_TOKEN").
		WithSuggestions("forge secrets sync", "export GITLAB_ACCESS_TOKEN=x; forge qa env-check"))
	detail := Detail(err)
	if detail.Message != "Read GitLab pipelines: GITLAB_ACCESS_TOKEN is required." {
		t.Fatalf("message %q", detail.Message)
	}
	if detail.Reason == nil || *detail.Reason != "SW_GITLAB_AUTH_REQUIRED" || detail.Hint == nil || *detail.Hint != "Export a read_api token as GITLAB_ACCESS_TOKEN." {
		t.Fatalf("reason %v, hint %v", detail.Reason, detail.Hint)
	}
	actions := *detail.Actions
	for i, want := range []string{"forge secrets sync", "export GITLAB_ACCESS_TOKEN=x; forge qa env-check"} {
		if actions[i].Kind != contract.ErrorActionKindCopy || strings.Join(*actions[i].Args, " ") != want {
			t.Fatalf("action %d: %+v; no app runs a command for the person, so it is copied", i, actions[i])
		}
	}
}

func TestALoginCommandLogsInToItsAccount(t *testing.T) {
	AccountTitles["aws"] = "AWS"
	detail := Detail(clierror.New("SW_AWS_SESSION_INVALID", "the session expired").WithSuggestions("forge aws login"))
	action := (*detail.Actions)[0]
	if action.Kind != contract.ErrorActionKindLogin || action.Account == nil || *action.Account != "aws" || action.Title != "Log in to AWS" || action.Args != nil {
		t.Fatalf("action %+v", action)
	}
}

func TestJoinedErrorsAreDescribedOneByOne(t *testing.T) {
	err := errors.Join(
		clierror.New("SW_GITHUB_AUTH_REQUIRED", "GITHUB_TOKEN is required").WithHint("copy .env.example to .env"),
		errors.New("the GitLab API is unreachable"),
	)
	parts := Details(err)
	if len(parts) != 2 || parts[1].Reason != nil || parts[1].Message != "The GitLab API is unreachable." {
		t.Fatalf("parts %+v", parts)
	}
	if joined := Detail(err); !strings.Contains(joined.Message, "GITHUB_TOKEN is required.") || strings.Contains(joined.Message, "SW_") {
		t.Fatalf("joined message %q", joined.Message)
	}
}

func TestAccountCommandsOpenTheAccount(t *testing.T) {
	AccountTitles["gitlab"] = "GitLab"
	detail := Detail(clierror.New("SW_GITLAB_AUTH_REQUIRED", "the GitLab access token is not set up").WithSuggestions("forge accounts set gitlab"))
	action := (*detail.Actions)[0]
	if action.Kind != contract.ErrorActionKindSettings || action.Account == nil || *action.Account != "gitlab" || action.Title != "Set up GitLab" {
		t.Fatalf("action %+v", action)
	}
}
