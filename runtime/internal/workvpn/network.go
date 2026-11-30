package workvpn

import (
	"context"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// ApplyPolicy replaces only our nftables table before allowing kernel forwarding.
func ApplyPolicy(ctx context.Context, r runner.Runner, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	text := c.Firewall()
	if _, err := r.Run(ctx, runner.Command{Name: "nft", Args: []string{"list", "table", "inet", "forge_work_vpn"}, DiscardOutput: true}); err == nil {
		text = "delete table inet forge_work_vpn\n" + text
	}
	for _, args := range [][]string{{"--check", "-f", "-"}, {"-f", "-"}} {
		if _, err := r.Run(ctx, runner.Command{Name: "nft", Args: args, Stdin: strings.NewReader(text), DiscardOutput: true}); err != nil {
			return err
		}
	}
	// The sysctl file covers later interfaces; this covers one OpenVPN already created.
	if _, err := os.Stat("/proc/sys/net/ipv4/conf/" + Interface); err == nil {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+Interface+"/rp_filter", []byte("2\n"), 0o600); err != nil { //nolint:forbidigo // ok(files): sets rp_filter in /proc, not a file
			return err
		}
	}
	if _, err := r.Run(ctx, runner.Command{Name: "modprobe", Args: []string{"tcp_bbr"}, DiscardOutput: true}); err != nil {
		return err
	}
	_, err := r.Run(ctx, runner.Command{Name: "sysctl", Args: []string{"-w", "net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr", "net.ipv4.ip_forward=1"}, DiscardOutput: true})
	return err
}
