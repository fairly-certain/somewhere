package gateway

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestProbesTreatAnyAnswerAsReachable pins the route probes: a TCP dial that
// connects passes and a refused one fails, and an HTTP route passes on any
// response, an authentication failure included, failing only when nothing
// answers.
func TestProbesTreatAnyAnswerAsReachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := listener.Addr().String()
	if err := dialProbe(context.Background(), open); err != nil {
		t.Fatalf("open port: %v", err)
	}
	_ = listener.Close()
	if err := dialProbe(context.Background(), open); err == nil {
		t.Fatal("a closed port was reachable")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	url := server.URL + "/probe.pom"
	if err := httpProbe(context.Background(), url, ""); err != nil {
		t.Fatalf("401 must prove the route: %v", err)
	}
	reusing := ReusingHTTPProbe()
	for range 2 {
		if err := reusing(context.Background(), url, ""); err != nil {
			t.Fatalf("reusing probe: %v", err)
		}
	}
	server.Close()
	if err := httpProbe(context.Background(), url, ""); err == nil {
		t.Fatal("a stopped server was reachable")
	}
	if err := httpProbe(context.Background(), url, "::not a url"); err == nil {
		t.Fatal("an invalid proxy URL must fail")
	}
}
