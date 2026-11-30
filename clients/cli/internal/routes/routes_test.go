package routes

import (
	"bytes"
	"testing"
)

func TestMergeAndParseWebRoutes(t *testing.T) {
	first := MergeWebRoutes(nil, DefaultWebRoutes(0, 0, func(string) bool { return false }))
	parsed, problems := ParseWebRoutes(first)
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	if len(parsed) != 2 || parsed[0].Name != "api" || parsed[1].Name != "frontend" {
		t.Fatalf("unexpected parsed routes: %+v", parsed)
	}
	withCustom := append([]byte("custom 4000\n"), first...)
	second := MergeWebRoutes(withCustom, DefaultWebRoutes(30001, 8080, func(svc string) bool { return svc == "api-gateway" }))
	if again := MergeWebRoutes(second, DefaultWebRoutes(30001, 8080, func(svc string) bool { return svc == "api-gateway" })); !bytes.Equal(second, again) {
		t.Fatal("MergeWebRoutes is not idempotent")
	}
	parsed2, problems2 := ParseWebRoutes(second)
	if len(problems2) != 0 || len(parsed2) != 4 {
		t.Fatalf("unexpected merged parse: routes=%+v problems=%v", parsed2, problems2)
	}
}
