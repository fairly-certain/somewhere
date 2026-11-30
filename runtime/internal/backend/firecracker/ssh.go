package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"golang.org/x/crypto/ssh"
)

var sshHostname = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,62})\.forge\.test$`)

// SSHHost is the guest's name in the Forge DNS zone: SSH, exec and every other
// client that is not a browser reach the guest directly by it. URLHost is the
// browser's <machine>.localhost, which only forged's web proxy serves.
func (Backend) SSHHost(name string) string { return name + ".forge.test" }
func (Backend) SSHConfigMarkers() (string, string) {
	return "# forge firecracker machines", "# end forge firecracker machines"
}
func sshLiteral(value string) string { return strconv.Quote(strings.ReplaceAll(value, "%", "%%")) }
func (b Backend) SSHConfigBlock(home string) string {
	start, end := b.SSHConfigMarkers()
	imports := ""
	for _, id := range b.options.ImportedMachineIDs {
		imports += " --imported-machine " + sshLiteral(id)
	}
	for _, id := range b.options.ImportedBaseGenerations {
		imports += " --imported-generation " + sshLiteral(id)
	}
	return start + "\nHost *.forge.test\n  IdentityFile " + sshLiteral(home+"/.ssh/id_ed25519") + "\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  CheckHostIP no\n  VerifyHostKeyDNS no\n  UpdateHostKeys no\n  HostKeyAlgorithms ssh-ed25519\n  KnownHostsCommand " + strconv.Quote(b.options.Binary) + " host runtime ssh-known-hosts --socket " + sshLiteral(b.options.Socket) + imports + " %k %H\n" + end + "\n"
}
func (b Backend) sshTarget(ctx context.Context, r runner.Runner, name string) (applicationTarget, error) {
	t, err := b.resolve(ctx, r, name)
	if err != nil {
		return t, err
	}
	stage, root, identity := t.guestIdentity()
	o := t.Observation
	if t.Instance.State != "running" || !o.ControlReady || stage != "ready" || root == nil || o.RootDisk == nil || o.RootDisk.ID != root.ID || o.RootDisk.GUID != root.GUID || o.RootDisk.MachineID != t.Instance.ID || o.RootDisk.Stage != "ready" || root.Stage != "ready" {
		return applicationTarget{}, errors.New("SSH requires the checked running application root and guest identity")
	}
	if t.Imported {
		return t, nil
	}
	if identity == nil {
		return applicationTarget{}, errors.New("application identity is unavailable")
	}
	binding := identity.Binding
	if binding.MachineID != t.Instance.ID || binding.Name != name || binding.RootID != root.ID || binding.RootGUID != root.GUID {
		return applicationTarget{}, errors.New("SSH identity differs from the current application root")
	}
	return t, nil
}

// SSHKnownHosts supplies only a public key proven against the retained identity.
// It is read-only and never wakes a guest or accepts a key from the network.
func (b Backend) SSHKnownHosts(ctx context.Context, r runner.Runner, host, lookup string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	name := sshHostname.FindStringSubmatch(host)
	if len(name) != 2 || !validSSHLookup(lookup) {
		return "", errors.New("SSH key lookup requires a canonical Forge guest host-key alias")
	}
	t, err := b.sshTarget(ctx, r, name[1])
	if err != nil {
		return "", err
	}
	reply, err := r.Run(ctx, b.ExecCommand(t.Instance, runner.Command{Name: "/usr/bin/head", Args: []string{"--bytes=16384", "--", "/etc/ssh/ssh_host_ed25519_key.pub"}}))
	if err != nil {
		return "", fmt.Errorf("read checked guest SSH public key: %w", err)
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(reply.Stdout)
	if err != nil || len(options) != 0 || strings.TrimSpace(string(rest)) != "" || key.Type() != ssh.KeyAlgoED25519 {
		return "", errors.New("guest returned an invalid SSH host public key")
	}
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	digest := sha256.Sum256([]byte(canonical))
	_, _, identity := t.guestIdentity()
	if !t.Imported && hex.EncodeToString(digest[:]) != identity.PublicKeys["ed25519"] {
		return "", errors.New("guest SSH public key differs from its retained identity")
	}
	return lookup + " " + canonical + "\n", nil
}

func (b Backend) PrepareSSH(ctx context.Context, r runner.Runner, expected backend.Instance) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	t, err := b.sshTarget(ctx, r, expected.Name)
	if err != nil {
		return err
	}
	if t.Instance.ID != expected.ID || t.Instance.Username != expected.Username {
		return errors.New("application identity changed before SSH preparation")
	}
	_, err = r.Run(ctx, b.ExecCommand(t.Instance, runner.Command{Name: "sudo", Args: []string{"-n", "/usr/bin/systemctl", "enable", "--now", "ssh.service"}}))
	return err
}

var sshLookupDNS = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func validSSHLookup(lookup string) bool {
	host := lookup
	if strings.HasPrefix(lookup, "[") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(lookup)
		if err != nil {
			return false
		}
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return false
		}
	}
	return net.ParseIP(host) != nil || sshLookupDNS.MatchString(host)
}
