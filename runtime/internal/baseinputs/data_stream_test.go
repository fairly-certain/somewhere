package baseinputs

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Exercise the real framed client. The peer supplies wire input, not a fake
// database implementation. Only the host's secret-release contract is tested.
func TestDataInputRequiresBoundApplicationAcknowledgement(t *testing.T) {
	for _, scenario := range []string{"transport only", "wrong plan", "wrong boot", "valid fragmented", "cached result"} {
		t.Run(scenario, func(t *testing.T) {
			build, receipt := dataApprovalInput(t, exactBuildRequest(t))
			prepared, err := PrepareData(t.Context(), filepath.Join(t.TempDir(), "plan"), build, receipt, strings.Repeat("b", 64))
			if err != nil {
				t.Fatal(err)
			}
			boot := "4d2924e5-7134-4c6f-9501-69871bb5811b"
			const secret = "synthetic-data-secret"
			client, peer := net.Pipe()
			defer func() { _ = client.Close(); _ = peer.Close() }()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			seen := make(chan []byte, 1)
			peerDone := make(chan error, 1)
			go func() {
				defer func() { _ = peer.Close() }()
				read := func() (byte, []byte, error) {
					var header [5]byte
					if _, err := io.ReadFull(peer, header[:]); err != nil {
						return 0, nil, err
					}
					size := binary.BigEndian.Uint32(header[1:])
					if size > 64<<10 {
						return 0, nil, io.ErrShortBuffer
					}
					body := make([]byte, size)
					_, err := io.ReadFull(peer, body)
					return header[0], body, err
				}
				write := func(kind byte, value any) error {
					body, err := json.Marshal(value)
					if err != nil {
						return err
					}
					if kind == 4 {
						body = append(body, '\n')
					}
					parts := [][]byte{body}
					if scenario == "valid fragmented" && kind == 4 {
						parts = [][]byte{body[:1], body[1 : len(body)/2], body[len(body)/2:]}
					}
					for _, part := range parts {
						var header [5]byte
						header[0] = kind
						binary.BigEndian.PutUint32(header[1:], uint32(len(part)))
						if _, err := peer.Write(header[:]); err != nil {
							return err
						}
						if _, err := peer.Write(part); err != nil {
							return err
						}
					}
					return nil
				}
				_, request, err := read()
				if err != nil || bytes.Contains(request, []byte(secret)) {
					peerDone <- io.ErrUnexpectedEOF
					return
				}
				if err := write(7, guestcontrol.Ready{Protocol: 1, Version: "wire-peer", BootID: boot}); err != nil {
					peerDone <- err
					return
				}
				if scenario == "transport only" {
					peerDone <- write(6, 1)
					return
				}
				if scenario != "cached result" {
					event := dataEvent{Kind: "ready", PlanSHA256: prepared.SHA256, GuestBootID: boot}
					if scenario == "wrong plan" {
						event.PlanSHA256 = strings.Repeat("0", 64)
					}
					if scenario == "wrong boot" {
						event.GuestBootID = "another-boot"
					}
					if err := write(4, event); err != nil {
						peerDone <- err
						return
					}
					kind, body, err := read()
					if scenario == "wrong plan" || scenario == "wrong boot" {
						if err == nil && kind == 2 && len(body) > 0 {
							seen <- body
						}
						peerDone <- nil
						return
					}
					if err != nil || kind != 2 {
						peerDone <- io.ErrUnexpectedEOF
						return
					}
					var envelope bytes.Buffer
					_, _ = envelope.Write(body)
					for {
						kind, part, err := read()
						if err != nil {
							peerDone <- err
							return
						}
						if kind == 3 {
							break
						}
						if kind != 2 {
							peerDone <- io.ErrUnexpectedEOF
							return
						}
						_, _ = envelope.Write(part)
					}
					seen <- envelope.Bytes()
				}
				started := time.Now().UTC()
				result := DataResult{Schema: 2, PlanSHA256: prepared.SHA256, Target: build.Plan.Spec.Target, GuestBootID: boot, StartedAt: started, CompletedAt: started, SchemaSHA256: strings.Repeat("c", 64), SchemaNamespaces: []string{"app", "public"}, SourceVersion: "16.15", LocalVersion: "16.15", Fetch: DataFetchResult{Tenant: 181, Since: "2024-09-01", Fetched: started.Format(time.RFC3339), Tables: []DataTableResult{{Table: "synthetic", Mode: "shared", After: 1, Added: 1}}}}
				if err := write(4, dataEvent{Kind: "result", PlanSHA256: prepared.SHA256, GuestBootID: boot, Result: &result}); err != nil {
					peerDone <- err
					return
				}
				peerDone <- write(6, 0)
			}()
			var resolutions atomic.Int32
			_, err = ExecuteData(t.Context(), client, guestcontrol.Request{Method: "exec", User: "user", ExpectedBootID: boot, Argv: []string{"data-command"}}, prepared, boot, func() (string, error) { resolutions.Add(1); return secret, nil }, nil)
			valid := scenario == "valid fragmented" || scenario == "cached result"
			if (err == nil) != valid {
				t.Fatal("unexpected protocol outcome", scenario, err)
			}
			if scenario == "transport only" && !strings.Contains(err.Error(), "preflight failed before temporary QA access") {
				t.Fatal("preflight refusal incorrectly claimed a data attempt record", err)
			}
			if peerErr := <-peerDone; peerErr != nil {
				t.Fatal("wire peer failed", peerErr)
			}
			if scenario == "valid fragmented" {
				if resolutions.Load() != 1 {
					t.Fatal("valid preflight did not resolve exactly once")
				}
				received := <-seen
				if len(received) < 4 || binary.BigEndian.Uint32(received[:4]) != uint32(len(secret)) || string(received[4:]) != secret {
					t.Fatal("secret did not use the bounded stdin envelope")
				}
			} else if resolutions.Load() != 0 || len(seen) != 0 {
				t.Fatal("secret resolved or sent without the required application acknowledgement")
			}
		})
	}
}
