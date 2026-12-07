package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/tailscale"
	"tailscale.com/tsnet"
)

func newProductionTailscaleDriver() *tailscale.Driver {
	return &tailscale.Driver{
		Factory: newTSNetNodeFactory(),
	}
}

func newTSNetNodeFactory() tailscale.NodeFactory {
	return func(ctx context.Context, stateDir, hostname string, authKey []byte, _ driver.ProfileMeta) (tailscale.NodeDialer, error) {
		if dir := strings.TrimSpace(stateDir); dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create tsnet state dir %q: %w", dir, err)
			}
		}

		srv := &tsnet.Server{
			Dir:      strings.TrimSpace(stateDir),
			Hostname: strings.TrimSpace(hostname),
			AuthKey:  strings.TrimSpace(string(authKey)),
		}
		if err := srv.Start(); err != nil {
			_ = srv.Close()
			return nil, fmt.Errorf("start tsnet server: %w", err)
		}
		if _, err := srv.Up(ctx); err != nil {
			_ = srv.Close()
			return nil, fmt.Errorf("bring up tsnet server: %w", err)
		}
		return &tsnetNodeDialer{srv: srv}, nil
	}
}

type tsnetNodeDialer struct {
	srv *tsnet.Server
}

func (d *tsnetNodeDialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	return d.srv.Dial(ctx, "tcp", addr.String())
}

func (d *tsnetNodeDialer) DialUDP(ctx context.Context, addr netip.AddrPort) (driver.DatagramConn, error) {
	conn, err := d.srv.Dial(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return &netConnDatagram{conn: conn}, nil
}

func (d *tsnetNodeDialer) Close() error {
	return d.srv.Close()
}

type netConnDatagram struct {
	conn net.Conn
}

func (c *netConnDatagram) ReadDatagram(b []byte) (int, error) {
	return c.conn.Read(b)
}

func (c *netConnDatagram) WriteDatagram(b []byte) error {
	_, err := c.conn.Write(b)
	return err
}

func (c *netConnDatagram) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *netConnDatagram) Close() error {
	return c.conn.Close()
}
