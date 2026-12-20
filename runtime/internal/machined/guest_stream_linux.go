package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// HTTP remains responsible for connection lifetime, cancellation and shutdown.
// A stream never hijacks a connection or leaves the service's handler drain.
func registerGuestRoutes(mux *http.ServeMux, registry *Registry) {
	capacity := make(chan struct{}, 64)
	for _, credentials := range []bool{false, true} {
		endpoint := "guest-control"
		if credentials {
			endpoint = "credential-control"
		}
		mux.HandleFunc("POST /v1/machines/{id}/"+endpoint, func(w http.ResponseWriter, request *http.Request) {
			if request.Header.Get("Content-Type") != guestStreamType {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-guest-stream", Message: "expected the supported binary guest stream"})
				return
			}
			select {
			case capacity <- struct{}{}:
				defer func() { <-capacity }()
			default:
				writeJSON(w, http.StatusTooManyRequests, apiError{Code: "guest-capacity", Message: "runtime guest connection capacity is full"})
				return
			}
			controller := http.NewResponseController(w)
			if err := controller.EnableFullDuplex(); err != nil {
				writeJSON(w, http.StatusInternalServerError, apiError{Code: "guest-stream-unavailable", Message: "full-duplex local HTTP is required"})
				return
			}
			admission, cancel := context.WithTimeout(request.Context(), 5*time.Second)
			expectedAttemptID := request.URL.Query().Get("expected_attempt_id")
			connection, bootID, username, err := registry.openGuestControl(admission, request.PathValue("id"), credentials, expectedAttemptID)
			cancel()
			if err != nil {
				writeGuestAdmissionError(w, err)
				return
			}
			defer func() { _ = connection.Close() }()
			w.Header().Set("Content-Type", guestStreamType)
			w.Header().Set(protocolHeader, strconv.Itoa(ProtocolVersion))
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
			if err := controller.Flush(); err != nil {
				return
			}
			client := &serverGuestStream{reader: request.Body, writer: w, controller: controller}
			// Failures after the binary handshake travel as protocol failures or
			// connection loss. Never append JSON or command data to an open stream.
			_ = guestcontrol.Proxy(request.Context(), client, connection, bootID, username)
		})
	}
	mux.HandleFunc("POST /v1/machines/{id}/guest-upgrade", func(w http.ResponseWriter, request *http.Request) {
		id := request.PathValue("id")
		if !importIDPattern.MatchString(id) {
			writeMachineError(w, ErrMachineNotFound)
			return
		}
		var req GuestUpgradeRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, maxMessageSize))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-guest-upgrade", Message: "expected a valid guest upgrade request within the message limit"})
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-guest-upgrade", Message: "guest upgrade request must contain one JSON object"})
			return
		}
		result, err := registry.UpgradeGuestAgent(request.Context(), id, req)
		if err != nil {
			writeGuestUpgradeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}

func writeGuestAdmissionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrCredentialTarget):
		writeJSON(w, http.StatusForbidden, apiError{Code: "credentials-forbidden", Message: err.Error()})
	case errors.Is(err, ErrPublicBuild):
		writeJSON(w, http.StatusForbidden, apiError{Code: "reusable-builder-protected", Message: "reusable builders require fixed public build work; unrestricted guest commands and file delivery are excluded"})
	case errors.Is(err, ErrBaseVerification):
		writeVerificationError(w)
	case errors.Is(err, ErrMachineDestruction):
		writeDestructionReservationError(w)
	case errors.Is(err, ErrBuilderSeal):
		writeJSON(w, http.StatusConflict, apiError{Code: "builder-seal-held", Message: "guest commands are excluded by a builder sealing reservation"})
	case errors.Is(err, ErrLaunchChanged):
		writeJSON(w, http.StatusConflict, apiError{Code: "launch_changed", Message: "guest machine launch attempt changed; re-read machine state before retrying"})
	case errors.Is(err, ErrMachineNotFound):
		writeMachineError(w, err)
	default:
		writeJSON(w, http.StatusConflict, apiError{Code: "guest-unavailable", Message: "guest execution requires a verified running machine; no machine was started"})
	}
}

func writeGuestUpgradeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrMachineNotFound),
		errors.Is(err, ErrCredentialTarget),
		errors.Is(err, ErrPublicBuild),
		errors.Is(err, ErrBaseVerification),
		errors.Is(err, ErrMachineDestruction),
		errors.Is(err, ErrBuilderSeal),
		errors.Is(err, ErrLaunchChanged),
		errors.Is(err, ErrGuestUnavailable):
		writeGuestAdmissionError(w, err)
		return
	}
	var coded *clierror.Error
	if errors.As(err, &coded) {
		status := http.StatusConflict
		switch coded.Code {
		case "SW_GUEST_UPGRADE_INVALID",
			"SW_GUEST_UPGRADE_BINARY_MISSING",
			"SW_GUEST_UPGRADE_BINARY_INVALID",
			"SW_AGENT_IDENTITY_MISMATCH",
			"SW_AGENT_PLATFORM_UNSUPPORTED",
			"SW_UPDATE_BINARY_INVALID",
			"SW_UPDATE_BINARY_MISMATCH",
			"SW_UPDATE_MANIFEST_MISSING",
			"SW_UPDATE_MANIFEST_INVALID",
			"SW_UPDATE_MANIFEST_VERSION",
			"SW_UPDATE_SIGNATURE_MISSING",
			"SW_UPDATE_SIGNATURE_INVALID",
			"SW_UPDATE_SIGNATURE_NAMESPACE",
			"SW_UPDATE_SIGNER_UNKNOWN",
			"SW_UPDATE_SIGNER_REVOKED",
			"SW_UPDATE_SIGNER_EXPIRED",
			"SW_UPDATE_TRUST_ROOTS_UNCONFIGURED",
			"SW_UPDATE_CHECKSUM_MISMATCH":
			status = http.StatusBadRequest
		}
		detail := ""
		if coded.Cause != nil {
			detail = coded.Cause.Error()
		}
		writeJSON(w, status, apiError{Code: coded.Code, Message: coded.Message, Detail: detail})
		return
	}
	writeJSON(w, http.StatusInternalServerError, apiError{Code: "guest-upgrade-failed", Message: err.Error()})
}

// UpgradeGuestAgent verifies and live hot-swaps sw-guestd inside a running machine owned
// by r, updating the active launch record's observed guest_version on success.
func (r *Registry) UpgradeGuestAgent(ctx context.Context, id string, req GuestUpgradeRequest) (GuestUpgradeResult, error) {
	// Verify admission up front so stopped/unknown machines fail cleanly before reading artifacts.
	conn, _, _, err := r.openGuestControl(ctx, id, false, req.ExpectedAttempt)
	if err != nil {
		return GuestUpgradeResult{}, err
	}
	_ = conn.Close()

	opts := GuestUpgradeOptions{
		MachineID: id,
		OpenControl: func(callCtx context.Context) (net.Conn, error) {
			c, _, _, openErr := r.openGuestControl(callCtx, id, false, req.ExpectedAttempt)
			return c, openErr
		},
		EvidenceHome: req.EvidenceHome,
	}
	result, err := UpgradeGuestAgent(ctx, req, opts)
	if err != nil {
		return result, err
	}
	if result.Upgraded && result.ToVersion != "" {
		_ = r.recordGuestVersion(ctx, id, result.ToVersion)
	}
	return result, nil
}

func (r *Registry) recordGuestVersion(ctx context.Context, id, guestVersion string) error {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	attempts, err := r.activeLaunchesForMachine(ctx, id)
	if err != nil {
		return err
	}
	for _, attempt := range attempts {
		if attempt.MachineID != id || launchTerminal(attempt.Stage) || attempt.Stage != "running" {
			continue
		}
		attempt.Process.GuestVersion = guestVersion
		attempt.UpdatedAt = time.Now().UTC()
		return r.saveLaunch(ctx, attempt, false)
	}
	return nil
}

type serverGuestStream struct {
	reader     io.ReadCloser
	writer     io.Writer
	controller *http.ResponseController
	once       sync.Once
}

func (s *serverGuestStream) Read(data []byte) (int, error) { return s.reader.Read(data) }

func (s *serverGuestStream) Write(data []byte) (int, error) {
	n, err := s.writer.Write(data)
	if err == nil {
		err = s.controller.Flush()
	}
	return n, err
}

func (s *serverGuestStream) Close() error {
	var result error
	s.once.Do(func() {
		// Interrupt a blocked body read before Close can attempt to drain it.
		result = errors.Join(s.SetDeadline(time.Now()), s.reader.Close())
	})
	return result
}

func (*serverGuestStream) LocalAddr() net.Addr {
	return &net.UnixAddr{Net: "unix", Name: "forge-runtime"}
}

func (*serverGuestStream) RemoteAddr() net.Addr {
	return &net.UnixAddr{Net: "unix", Name: "forge-client"}
}

func (s *serverGuestStream) SetDeadline(deadline time.Time) error {
	return errors.Join(s.SetReadDeadline(deadline), s.SetWriteDeadline(deadline))
}

func (s *serverGuestStream) SetReadDeadline(deadline time.Time) error {
	return s.controller.SetReadDeadline(deadline)
}

func (s *serverGuestStream) SetWriteDeadline(deadline time.Time) error {
	return s.controller.SetWriteDeadline(deadline)
}
