// Package helper is the native gateway's root helper: a small process with a fixed
// command set that starts OpenVPN on a utun and routes the work prefixes through it.
// It takes no paths, prefixes or arguments from its client; everything comes from a
// root-owned configuration file.
package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// Version is the protocol version. A client and helper that differ refuse each other.
const Version = 1

// Commands the helper accepts.
const (
	CommandStatus   = "status"
	CommandStart    = "start"
	CommandStop     = "stop"
	CommandRoutes   = "routes"
	CommandFlushDNS = "flush-dns"
)

// Request is one command, sent as a single JSON line.
type Request struct {
	Version int    `json:"version"`
	Command string `json:"command"`
}

// Response reports the result and the helper's state after it.
type Response struct {
	Version int    `json:"version"`
	Error   string `json:"error,omitempty"`
	State
}

// State is what the helper knows about the tunnel.
type State struct {
	Running bool     `json:"running"`
	Tunnel  string   `json:"tunnel,omitempty"`
	Index   int      `json:"index,omitempty"`
	Routes  []string `json:"routes,omitempty"`
	// Management is OpenVPN's management socket while it runs.
	Management string `json:"management,omitempty"`
	// Exit describes how the last OpenVPN process ended.
	Exit string `json:"exit,omitempty"`
	// Build is the helper's own commit, so forge can tell when it needs reinstalling.
	Build string `json:"build,omitempty"`
}

// Call sends one command to the helper listening on socket.
func Call(ctx context.Context, socket, command string) (State, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return State{}, fmt.Errorf("the VPN helper is not running at %s: %w", socket, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// A helper that refuses this user closes at once, so the write can fail as well as the read.
	refused := errors.New("the VPN helper closed the connection; check that it runs for this user")
	if err := json.NewEncoder(conn).Encode(Request{Version: Version, Command: command}); err != nil {
		return State{}, refused
	}
	var response Response
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		return State{}, refused
	}
	if response.Version != Version {
		return response.State, fmt.Errorf("the VPN helper speaks protocol %d, this client %d; restart it from this build", response.Version, Version)
	}
	if response.Error != "" {
		return response.State, errors.New(response.Error)
	}
	return response.State, nil
}
