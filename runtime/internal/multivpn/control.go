package multivpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// GatewayHandler exposes optional Split-Tunnel Gateway lifecycle controls over the
// sw-vpnd multi control socket.
type GatewayHandler interface {
	StatusAny() any
	StartJSON(ctx context.Context, raw json.RawMessage) (any, error)
	StopAny() any
}

type controlRequest struct {
	Action     string         `json:"action"`
	VPN        string         `json:"vpn,omitempty"`
	Profile    *ProfileConfig `json:"profile,omitempty"`
	AttemptID  string         `json:"attempt_id,omitempty"`
	Code       string         `json:"code,omitempty"`
	Username   string         `json:"username,omitempty"`
	Password   string         `json:"password,omitempty"`
	Passphrase string         `json:"passphrase,omitempty"`
}

type peerUIDContextKey struct{}

const (
	// maxControlBodyBytes allows 256 KiB inline .ovpn/.conf payloads after JSON escaping.
	maxControlBodyBytes = 640 << 10
	maxGatewayBodyBytes = 32 << 10
)

func peerUIDPolicyMiddleware(allowedUID int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowedUID >= 0 {
			uid, ok := r.Context().Value(peerUIDContextKey{}).(int)
			if !ok || (uid != 0 && uid != allowedUID) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"code":  "SW_VPN_HELPER_PEER_FORBIDDEN",
					"error": "caller UID is not authorized to control this VPN helper",
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ServeControl serves the manager's HTTP control API over a Unix domain socket:
//   - GET  /v1/vpns    -> list all configured VPN profiles and live statuses
//   - GET  /v1/health  -> overall health + count of connected VPNs
//   - POST /v1/control -> actions: status, up/start, down/off/stop, switch-default
func ServeControl(ctx context.Context, socketPath string, manager *Manager) error {
	return ServeControlWithOwner(ctx, socketPath, -1, manager)
}

// ServeControlWithOwner is ServeControl that, when running as root with clientUID >= 0,
// hands ownership of the control socket (0600) to clientUID so unprivileged swd can dial it.
func ServeControlWithOwner(ctx context.Context, socketPath string, clientUID int, manager *Manager) error {
	return ServeControlWithGateway(ctx, socketPath, clientUID, manager, nil)
}

// ServeControlWithGateway serves the manager's HTTP control API plus optional
// `/v1/gateway` endpoints for dynamically toggling the Split-Tunnel Gateway bridge.
func ServeControlWithGateway(ctx context.Context, socketPath string, clientUID int, manager *Manager, gateway GatewayHandler) error {
	sockDir := filepath.Dir(socketPath)
	dirMode := os.FileMode(0o700)
	if os.Geteuid() == 0 && clientUID > 0 {
		// Allow the enrolled unprivileged user to traverse the root-owned parent directory
		// to reach the 0600 socket owned by clientUID.
		dirMode = 0o755
	}
	if err := os.MkdirAll(sockDir, dirMode); err != nil {
		return err
	}
	_ = os.Remove(socketPath)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", socketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	if os.Geteuid() == 0 && clientUID >= 0 {
		if err := os.Chown(socketPath, clientUID, -1); err != nil {
			_ = ln.Close()
			return err
		}
	}
	binSHA := ""
	if exe, exeErr := os.Executable(); exeErr == nil {
		if h, hErr := SHA256File(exe); hErr == nil {
			binSHA = h
		}
	}
	enforceUID := -1
	if os.Geteuid() == 0 && clientUID >= 0 {
		enforceUID = clientUID
	}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler:           newControlHandler(enforceUID, manager, gateway, binSHA),
		ConnContext: func(connCtx context.Context, c net.Conn) context.Context {
			if uid, credErr := peerUIDFromConn(c); credErr == nil {
				return context.WithValue(connCtx, peerUIDContextKey{}, uid)
			}
			return connCtx
		},
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = os.Remove(socketPath)
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func newControlHandler(enforceUID int, manager *Manager, gateway GatewayHandler, binSHA string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/version", func(w http.ResponseWriter, _ *http.Request) {
		sec := manager.SecurityPolicy()
		writeJSON(w, http.StatusOK, HelperVersionInfo{
			Protocol:      HelperProtocolVersion,
			RootMode:      sec.StrictRootMode || os.Geteuid() == 0,
			BinarySHA256:  binSHA,
			OpenVPNBinary: sec.PinnedOpenVPNBinary,
			OpenVPNSHA256: sec.PinnedOpenVPNSHA256,
			StateDir:      sec.HelperStateDir,
			Warning:       sec.Warning,
			Features:      HelperCapabilities(),
			RestoreErrors: manager.RestoreErrors(),
		})
	})
	mux.HandleFunc("GET /v1/vpns", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"default": manager.DefaultID(),
			"vpns":    manager.List(),
		})
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		list := manager.List()
		connected := 0
		degraded := 0
		disconnected := 0
		for _, s := range list {
			if s.State == StateConnected {
				connected++
				if strings.TrimSpace(s.Problem) != "" {
					degraded++
				}
			} else {
				disconnected++
			}
		}
		restoreErrors := manager.RestoreErrors()
		monitorStatus := manager.MonitorStatus()
		idle := len(list) == 0 && len(restoreErrors) == 0
		ok := len(restoreErrors) == 0 && (idle || (connected > 0 && degraded == 0))
		payload := map[string]any{
			"ok":           ok,
			"idle":         idle,
			"connected":    connected,
			"degraded":     degraded,
			"disconnected": disconnected,
			"total":        len(list),
			"default":      manager.DefaultID(),
			"profiles":     list,
		}
		if len(restoreErrors) > 0 {
			payload["restore_errors"] = restoreErrors
		}
		if len(monitorStatus) > 0 {
			payload["monitor"] = monitorStatus
		}
		writeJSON(w, http.StatusOK, payload)
	})
	mux.HandleFunc("GET /v1/gateway", func(w http.ResponseWriter, _ *http.Request) {
		if gateway == nil {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "placement": "off"})
			return
		}
		writeJSON(w, http.StatusOK, gateway.StatusAny())
	})
	mux.HandleFunc("POST /v1/gateway/start", func(w http.ResponseWriter, r *http.Request) {
		if gateway == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "split-tunnel gateway bridge is not available in this helper"})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGatewayBodyBytes))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, err := gateway.StartJSON(r.Context(), body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("POST /v1/gateway/stop", func(w http.ResponseWriter, _ *http.Request) {
		if gateway == nil {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "placement": "off"})
			return
		}
		writeJSON(w, http.StatusOK, gateway.StopAny())
	})
	mux.HandleFunc("POST /v1/control", func(w http.ResponseWriter, r *http.Request) {
		var req controlRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBodyBytes)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		target := req.VPN
		if target == "" {
			target = manager.DefaultID()
		}
		switch req.Action {
		case "status":
			if req.VPN == "" {
				writeJSON(w, http.StatusOK, map[string]any{
					"default": manager.DefaultID(),
					"vpns":    manager.List(),
				})
				return
			}
			st, err := manager.Status(target)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": st})
		case "up", "start", "on", "connect":
			st, err := manager.UpWithCredentials(r.Context(), target, req.Username, req.Password, req.Passphrase)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": st})
		case "down", "stop", "off", "disconnect":
			if err := manager.Down(target); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			st, _ := manager.Status(target)
			writeJSON(w, http.StatusOK, map[string]any{"status": st})
		case "switch-default":
			if err := manager.SwitchDefault(target); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"default": manager.DefaultID()})
		case "upsert":
			if req.Profile == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile is required for upsert"})
				return
			}
			if err := manager.Upsert(*req.Profile); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			st, _ := manager.Status(req.Profile.ID)
			writeJSON(w, http.StatusOK, map[string]any{"status": st, "default": manager.DefaultID()})
		case "remove", "delete":
			if err := manager.Remove(target); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"removed": target, "default": manager.DefaultID()})
		case "submit-code":
			st, err := manager.SubmitCode(target, req.AttemptID, req.Code)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": st})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action: " + req.Action})
		}
	})

	return peerUIDPolicyMiddleware(enforceUID, mux)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
