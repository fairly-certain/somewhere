package cli

import "testing"

func TestPastTenseNamesTheSettledPeerWrite(t *testing.T) {
	for verb, want := range map[string]string{"enroll": "Enrolled", "revoke": "Revoked"} {
		if got := pastTense(verb); got != want {
			t.Errorf("pastTense(%q) = %q, want %q", verb, got, want)
		}
	}
}
