package gitmirror

import "testing"

func TestGitErrorKeepsTheLineThatNamesTheFailure(t *testing.T) {
	stderr := "remote: \nremote: ========================================================================\nremote: \nremote: Failed to get username: Internal API unreachable\nremote: \nremote: ========================================================================\nremote: \nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n"
	if got := lastLine(stderr); got != "remote: Failed to get username: Internal API unreachable" {
		t.Fatalf("detail: %q", got)
	}
	if got := lastLine("warning: something\nfatal: Authentication failed\n"); got != "fatal: Authentication failed" {
		t.Fatalf("detail: %q", got)
	}
	if got := lastLine("just one line\n"); got != "just one line" {
		t.Fatalf("detail: %q", got)
	}
}
