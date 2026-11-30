package baseinputs

import "testing"

func TestJavaVersionMatchesAcceptsAVendorPatchComponent(t *testing.T) {
	for text, want := range map[string]bool{
		`openjdk version "21.0.12" 2026-07-21 LTS`:   true,
		`openjdk version "21.0.12.1" 2026-08-18 LTS`: true,
		`openjdk version "21.0.13" 2026-10-20 LTS`:   false,
		`openjdk version "21.0.1" 2023-10-17 LTS`:    false,
		`openjdk version "1.8.0_462"`:                false,
	} {
		if got := javaVersionMatches(text, "21.0.12"); got != want {
			t.Errorf("%q: got %v want %v", text, got, want)
		}
	}
	if !javaVersionMatches(`openjdk version "1.8.0_462"`, "1.8.0_462") {
		t.Error("the Java 8 form must still match")
	}
}
