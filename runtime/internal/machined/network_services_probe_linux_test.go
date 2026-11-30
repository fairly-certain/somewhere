package machined

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNetworkServiceReadinessUsesItsOwnTCPGeneration(t *testing.T) {
	t.Parallel()
	for _, marker := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		t.Run(marker[:1], func(t *testing.T) {
			t.Parallel()
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
			finished := make(chan error, 1)
			go func() {
				finished <- func() error {
					connection, err := listener.Accept()
					if err != nil {
						return err
					}
					defer func() { _ = connection.Close() }()
					_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
					var size [2]byte
					if _, err := io.ReadFull(connection, size[:]); err != nil {
						return err
					}
					request := make([]byte, int(binary.BigEndian.Uint16(size[:])))
					if _, err := io.ReadFull(connection, request); err != nil {
						return err
					}
					if len(request) < 12 {
						return io.ErrUnexpectedEOF
					}
					// Verify the actual DNS question rather than depending on the resolver's
					// implementation of names or its random transaction identifier.
					offset := 12
					labels := []string{}
					for offset < len(request) && request[offset] != 0 {
						length := int(request[offset])
						offset++
						if offset+length > len(request) {
							return io.ErrUnexpectedEOF
						}
						labels = append(labels, string(request[offset:offset+length]))
						offset += length
					}
					if strings.Join(labels, ".") != "_forge-generation.forge.test" || offset+5 > len(request) || binary.BigEndian.Uint16(request[offset+1:offset+3]) != 16 {
						t.Error("readiness did not request its exact TXT name")
						return io.ErrUnexpectedEOF
					}
					end := offset + 5
					response := append([]byte(nil), request[:end]...)
					binary.BigEndian.PutUint16(response[2:4], 0x8180)
					binary.BigEndian.PutUint16(response[6:8], 1)
					binary.BigEndian.PutUint16(response[8:10], 0)
					binary.BigEndian.PutUint16(response[10:12], 0)
					response = append(response, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, 65, 64)
					response = append(response, marker...)
					binary.BigEndian.PutUint16(size[:], uint16(len(response)))
					if _, err := connection.Write(append(size[:], response...)); err != nil {
						return err
					}
					return nil
				}()
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ready := networkServiceGeneration(ctx, listener.Addr().String(), strings.Repeat("a", 64))
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
			if ready != (marker[0] == 'a') {
				t.Fatal("readiness accepted the wrong generation", ready)
			}
		})
	}
}
