package workvpn

import (
	"context"
	"debug/elf"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// InstallerScript installs public vendor packages, without profile or login data.
//
//go:embed install.sh
var InstallerScript []byte

// CheckDaemonBinary accepts only the Linux amd64 build the reference gateway runs.
func CheckDaemonBinary(path string) error {
	image, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("--daemon-binary must be a Linux amd64 sw-vpnd ELF binary: %w", err)
	}
	valid := image.Machine == elf.EM_X86_64 && image.Class == elf.ELFCLASS64
	_ = image.Close()
	if !valid {
		return errors.New("daemon binary architecture must be Linux amd64")
	}
	return nil
}

// Install writes only root-owned gateway files after validating the whole profile.
func Install(ctx context.Context, b Bundle) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("gateway installation requires root on Linux")
	}
	profile, err := b.OpenVPNConfig()
	if err != nil {
		return err
	}
	r := runner.ExecRunner{}
	// Stop the old process before replacing the management profile.
	_, _ = r.Run(ctx, runner.Command{Name: "systemctl", Args: []string{"stop", "sw-vpnd.service"}, DiscardOutput: true})
	if err := os.MkdirAll(Directory, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(Directory, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"ca.crt", "cert.crt", "key.key", "ta.key"} {
		if err := atomicfile.Write(Directory+"/"+name, b.Files[name], 0o600, 0o700); err != nil {
			return err
		}
	}
	if err := atomicfile.Write(Directory+"/client.conf", []byte(profile), 0o600, 0o700); err != nil {
		return err
	}
	if err := writeSystem(ctx, r, b.Config); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "forge-vpn-policy.service", "sw-vpnd.service", "forge-vpn-dns.service", "forge-vpn-proxy.service", "forge-vpn-web.service", "tailscaled.service"}, {"restart", "forge-vpn-policy.service", "sw-vpnd.service", "forge-vpn-dns.service", "forge-vpn-proxy.service", "forge-vpn-web.service"}} {
		if _, err := r.Run(ctx, runner.Command{Name: "systemctl", Args: args, DiscardOutput: true}); err != nil {
			return fmt.Errorf("gateway systemd setup failed: %w", err)
		}
	}
	return nil
}

// Reconfigure rewrites units, DNS and firewall from the saved configuration without
// restarting OpenVPN, so an upgrade or rule change keeps the current work login.
func Reconfigure(ctx context.Context, c Config) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("gateway reconfiguration requires root on Linux")
	}
	r := runner.ExecRunner{}
	if err := writeSystem(ctx, r, c); err != nil {
		return err
	}
	// Advertise the synthetic prefix with the work routes. Existing approvals are kept.
	if _, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"set", "--advertise-routes=" + strings.Join(c.TailnetRoutes(), ",")}, DiscardOutput: true}); err != nil {
		return fmt.Errorf("cannot update the gateway's advertised Tailscale routes: %w", err)
	}
	// Restarting the policy unit would also restart tailscaled and sw-vpnd, which require it.
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "forge-vpn-proxy.service", "forge-vpn-web.service"}, {"restart", "forge-vpn-dns.service", "forge-vpn-proxy.service", "forge-vpn-web.service"}} {
		if _, err := r.Run(ctx, runner.Command{Name: "systemctl", Args: args, DiscardOutput: true}); err != nil {
			return fmt.Errorf("gateway systemd reconfiguration failed: %w", err)
		}
	}
	return ensureServe(ctx, r)
}

// ensureServe publishes the controller page inside the tailnet. It never replaces
// a Serve configuration that something else owns.
func ensureServe(ctx context.Context, r runner.Runner) error {
	result, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"serve", "status", "--json"}})
	if err != nil {
		return fmt.Errorf("cannot read the Tailscale Serve configuration: %w", err)
	}
	current := strings.TrimSpace(string(result.Stdout))
	if strings.Contains(current, "http://"+WebAddress) {
		return nil
	}
	if current != "" && current != "{}" {
		return errors.New("the gateway's Tailscale Serve configuration belongs to something else; the controller page was not published")
	}
	if _, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"serve", "--bg", "--https=443", "http://" + WebAddress}, DiscardOutput: true}); err != nil {
		return fmt.Errorf("cannot publish the controller page with Tailscale Serve: %w", err)
	}
	return nil
}

// writeSystem stores the configuration and every file derived from it, then applies the firewall.
func writeSystem(ctx context.Context, r runner.Runner, c Config) error {
	if err := WriteConfig(c); err != nil {
		return err
	}
	if err := atomicfile.Write(Directory+"/dnsmasq.conf", []byte(c.DNSConfig()), 0o600, 0o700); err != nil {
		return err
	}
	for name, data := range systemFiles {
		if err := atomicfile.Write(name, []byte(data), 0o644, 0o755); err != nil {
			return err
		}
	}
	if err := ApplyPolicy(ctx, r, c); err != nil {
		return fmt.Errorf("gateway firewall policy could not be applied: %w", err)
	}
	return nil
}

// sysctlFile loosens reverse-path filtering on the VPN interface only. Replies from
// hostname-rule servers arrive there while the main table routes those servers publicly.
// systemd-sysctl applies it each time OpenVPN creates the interface. It also selects
// BBR: the Tailscale leg to clients loses about 1% of packets, which holds CUBIC to
// about 0.5 MB/s, while BBR keeps the proxy's client connections near the VPN's limit.
const sysctlFile = "/etc/sysctl.d/60-forge-vpn.conf"

var systemFiles = map[string]string{
	sysctlFile: "# Managed by Forge. The firewall drops new inbound connections on this interface.\nnet.ipv4.conf." + Interface + ".rp_filter = 2\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n",
	// systemd-modules-load runs before systemd-sysctl, so BBR exists when it is selected.
	"/etc/modules-load.d/forge-vpn.conf": "tcp_bbr\n",
	"/etc/systemd/system/forge-vpn-policy.service": `[Unit]
Description=Forge restricted work VPN forwarding policy
DefaultDependencies=no
Before=tailscaled.service sw-vpnd.service
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/sw-vpnd policy
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
`,
	"/etc/systemd/system/tailscaled.service.d/forge-vpn-policy.conf": `[Unit]
Requires=forge-vpn-policy.service
After=forge-vpn-policy.service
`,
	"/etc/systemd/system/sw-vpnd.service": `[Unit]
Description=Forge work VPN service
After=network-online.target tailscaled.service forge-vpn-policy.service
Wants=network-online.target
Requires=forge-vpn-policy.service
[Service]
ExecStart=/usr/local/sbin/sw-vpnd serve
Restart=on-failure
RestartSec=10
UMask=0077
RuntimeDirectory=sw-vpn
RuntimeDirectoryMode=0700
StateDirectory=sw-vpn
StateDirectoryMode=0700
TimeoutStopSec=15
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
`,
	"/etc/systemd/system/forge-vpn-dns.service": `[Unit]
Description=Forge work DNS on Tailscale
After=tailscaled.service forge-vpn-policy.service
Requires=forge-vpn-policy.service
[Service]
ExecStart=/usr/sbin/dnsmasq --conf-file=/etc/sw-vpn/dnsmasq.conf
Restart=on-failure
RestartSec=5
UMask=0077
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
`,
	"/etc/systemd/system/forge-vpn-web.service": `[Unit]
Description=Forge work VPN controller page and alerts
After=sw-vpnd.service tailscaled.service
Wants=sw-vpnd.service
[Service]
ExecStart=/usr/local/sbin/sw-vpnd web
Restart=always
RestartSec=5
UMask=0077
StateDirectory=sw-vpn
StateDirectoryMode=0700
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
`,
	"/etc/systemd/system/forge-vpn-proxy.service": `[Unit]
Description=Forge hostname rules through the work VPN
After=tailscaled.service forge-vpn-policy.service
Requires=forge-vpn-policy.service
[Service]
ExecStart=/usr/local/sbin/sw-vpnd proxy
Restart=always
RestartSec=5
UMask=0077
StateDirectory=sw-vpn
StateDirectoryMode=0700
RuntimeDirectory=sw-vpn-proxy
RuntimeDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
`,
}
