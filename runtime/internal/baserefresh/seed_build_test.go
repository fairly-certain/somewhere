package baserefresh

import (
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
)

func TestBuildLaneSeparatesStandaloneTargetsFromSharedLibraryServices(t *testing.T) {
	t.Parallel()
	cases := []struct {
		target baseinputs.RefreshTarget
		want   string
	}{
		{target: baseinputs.RefreshTarget{Name: "api"}, want: "api"},
		{target: baseinputs.RefreshTarget{Name: "web"}, want: "web"},
		{target: baseinputs.RefreshTarget{Name: "worker", Libraries: []string{"libs/common"}}, want: "services"},
		{target: baseinputs.RefreshTarget{Name: ""}, want: "services"},
	}
	for _, tc := range cases {
		if got := buildLane(tc.target); got != tc.want {
			t.Errorf("buildLane(%+v) = %q, want %q", tc.target, got, tc.want)
		}
	}
}
