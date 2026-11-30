package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestWatchAlertsOnlyForStatesThatNeedAPerson(t *testing.T) {
	for state, want := range map[string]bool{"needs-code": true, "authentication-failed": true, "unreachable": true, "connected": false, "connecting": false, "authenticating": false} {
		if got := watchAlert(state, true) != ""; got != want {
			t.Errorf("watchAlert(%q) alerts=%v, want %v", state, got, want)
		}
	}
	if watchAlert("disconnected", false) != "" || watchAlert("disconnected", true) == "" {
		t.Fatal("a requested disconnect must not alert; an unexpected one must")
	}
}

func TestPrintHealthShowsProblemsAndRecentFailures(t *testing.T) {
	var out bytes.Buffer
	h := &vpnHealth{VPNDNS: "ok", Problems: []string{"forge-vpn-proxy is failed"}, Proxy: &vpnProxyStats{Started: time.Now(), Proxied: 3, Failed: 1, Recent: []vpnProxyFailure{{Time: time.Now(), Host: "app.example.com", Port: 443, Reason: "work DNS failed"}}}}
	if err := printHealth(&out, h); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"problems: forge-vpn-proxy is failed", "3 proxied, 1 failed", "app.example.com:443 work DNS failed"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
}

func TestLaunchAgentDocumentEscapesArgumentsAndThrottles(t *testing.T) {
	agent := launchAgent{Label: "dev.fairlycertain.somewhere.vpn-native", Args: []string{"/Applications/Forge & Co/forge", "vpn", "native", "run"}, Throttle: 30 * time.Second}
	document := agent.document("/Users/someone/Library/Logs/forge-vpn-native.log")
	for _, want := range []string{"<string>/Applications/Forge &amp; Co/forge</string>", "<key>ThrottleInterval</key>\n\t<integer>30</integer>", "<string>dev.fairlycertain.somewhere.vpn-native</string>", "<key>KeepAlive</key>\n\t<true/>"} {
		if !strings.Contains(document, want) {
			t.Errorf("document lacks %q:\n%s", want, document)
		}
	}
	if strings.Contains(launchAgent{Label: watchLabel}.document("/tmp/x.log"), "ThrottleInterval") {
		t.Error("an agent without a throttle got one")
	}
}
