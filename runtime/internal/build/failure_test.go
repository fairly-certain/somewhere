package build

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// The five failure kinds the build reliability plan keeps apart map one to one, and a
// network failure is a dependency failure, not a compilation.
func TestTheFailureKindsStayDistinct(t *testing.T) {
	kinds := map[string]string{}
	for class, want := range map[string]string{
		ClassMissingJDK: FailureMissingJDK, ClassDependency: FailureDependency, ClassCompile: FailureCompilation,
		ClassTimeout: FailureTimeout, ClassOOM: FailureOOM, ClassNetwork: FailureDependency, ClassOK: "",
	} {
		got := Record{Class: class}.Failure()
		if got != want {
			t.Errorf("%s is %q, want %q", class, got, want)
		}
		kinds[got] = class
	}
	if (Record{Class: ClassEnv, Reason: "mis could not find its toolchain (JAVA_HOME is not set)"}).Failure() != FailureMissingJDK {
		t.Error("a missing JAVA_HOME is a missing JDK")
	}
}

// A build that never started is still recorded, with no log, and the views carry each
// record's failure kind and the bounded end of its log.
func TestAPreparedFailureIsRecordedAndViewsCarryLogTails(t *testing.T) {
	state := t.TempDir()
	spec := Spec{Name: "scheduler", StateDir: state, Command: runner.Command{Name: "gradlew", Args: []string{"bootJar"}, Dir: "/stack/scheduler"}}
	record, err := (Runner{}).Prepared(spec, ClassMissingJDK, "scheduler needs Java 25", "sdk install java 25", "")
	if err == nil || record.Log != "" || record.Class != ClassMissingJDK {
		t.Fatalf("record %+v err %v", record, err)
	}
	log := filepath.Join(state, "fe.log")
	if err := os.WriteFile(log, []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	latest, err := ReadLatest(state)
	if err != nil || latest["scheduler"].Reason != "scheduler needs Java 25" {
		t.Fatalf("latest %+v %v", latest, err)
	}
	latest["fe"] = Record{Name: "fe", Class: ClassCompile, Log: log}
	views := Views(latest, 2)
	if len(views) != 2 || views[0].Name != "fe" || len(views[0].LogTail) != 2 || views[0].LogTail[1] != "three" || views[1].Failure != FailureMissingJDK {
		t.Fatalf("views %+v", views)
	}
}
