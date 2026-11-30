package native

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsNeedTheHelperAndAShortStateDir(t *testing.T) {
	gateway := `"gateway": {"username": "someone", "routes": ["192.0.2.0/24"], "dns_server": "192.0.2.53", "dns_domains": ["work.test"], "proxy_domains": ["work.test"], "synthetic_prefix": "198.19.0.0/16"}`
	for name, tc := range map[string]struct {
		fields string
		ok     bool
	}{
		"helper":          {`"state_dir": "/tmp/forge-native", "helper": "/var/run/sw-vpn-helper.sock",`, true},
		"no helper":       {`"state_dir": "/tmp/forge-native",`, false},
		"relative helper": {`"state_dir": "/tmp/forge-native", "helper": "helper.sock",`, false},
		"interface":       {`"state_dir": "/tmp/forge-native", "interface": "utun4", "helper": "/var/run/sw-vpn-helper.sock",`, false},
		"long state dir":  {`"state_dir": "/` + strings.Repeat("d", 100) + `", "helper": "/var/run/sw-vpn-helper.sock",`, false},
	} {
		path := filepath.Join(t.TempDir(), "settings.json")
		data := `{"hostname": "forge-native", ` + tc.fields + gateway + `}`
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSettings(path); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
