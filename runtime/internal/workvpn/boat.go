package workvpn

import (
	_ "embed"
	"regexp"
	"strings"
)

// BoatGuestScript is installed in Boat sandboxes as /usr/local/sbin/forge-boat-vpn.
//
//go:embed boat-guest.sh
var BoatGuestScript []byte

var (
	boatIDPattern  = regexp.MustCompile(`^bx_[a-z0-9]{4,32}$`)
	authKeyPattern = regexp.MustCompile(`^tskey-auth-[A-Za-z0-9-]{10,200}$`)
)

// ValidBoatID accepts a Boat sandbox ID such as bx_example1.
func ValidBoatID(id string) bool { return boatIDPattern.MatchString(id) }

// ValidAuthKey accepts a Tailscale auth key. The pattern also keeps the key safe to
// pass inside a Keychain command on stdin.
func ValidAuthKey(key string) bool { return authKeyPattern.MatchString(key) }

// BoatHostname names a sandbox's tailnet device. A fork has a new ID, so its device
// never takes the source's name.
func BoatHostname(id string) string { return "boat-" + strings.TrimPrefix(id, "bx_") }
