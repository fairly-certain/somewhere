package contract

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

// The local socket's rules (contract/README.md), which every Go client of forged follows:
// every request carries APIHeader set to 1 and no Origin, so a browser page cannot reach the
// socket through a local proxy by accident. A delegated agent run names its delegation in
// DelegationHeader.
const (
	APIHeader        = "X-Sw-API"
	DelegationHeader = "Sw-Delegation"
)

// DefaultSocket is forged's socket: private to the user, under the state directory, at the
// path forge daemon install's units and the Mac app use.
func DefaultSocket() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock")
}

// forged's MCP export speaks one stateless revision of the Model Context Protocol, pinned as
// the daemon's protocol Generation mcp@<MCPRevision>. A client names each request's method,
// its tool or resource and the revision in the headers below, and its Intent key under
// MCPMetaKey in the request's _meta.
const (
	MCPRevision              = "2026-07-28"
	MCPTasksExtension        = "io.modelcontextprotocol/tasks"
	MCPMetaKey               = "dev.fairlycertain.somewhere/key"
	MCPHeaderProtocolVersion = "MCP-Protocol-Version"
	MCPHeaderMethod          = "Mcp-Method"
	MCPHeaderName            = "Mcp-Name"
)

// EncodeMCPHeader is value as an Mcp-Name header carries it: as it is when it is printable
// ASCII with no surrounding space, else base64 between =?base64? and ?=.
func EncodeMCPHeader(value string) string {
	plain := value != "" && strings.TrimSpace(value) == value && !strings.HasPrefix(value, "=?base64?")
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			plain = false
			break
		}
	}
	if plain {
		return value
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(value)) + "?="
}
