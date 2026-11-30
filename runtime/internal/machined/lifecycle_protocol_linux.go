package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerLifecycleRoutes(mux *http.ServeMux, registry *Registry) {
	registerLaunchHistoryRoutes(mux, registry)
	for _, action := range []string{"canary-start", "canary-stop"} {
		mux.HandleFunc("POST /v1/machines/{id}/"+action, func(w http.ResponseWriter, request *http.Request) {
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
				writeLifecycleError(w, err)
				return
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
			decoder.DisallowUnknownFields()
			var start CanaryStartRequest
			var stop CanaryStopRequest
			var target any = &start
			if action == "canary-stop" {
				target = &stop
			}
			if err := decoder.Decode(target); err != nil {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-canary-request", Message: "expected a typed canary lifecycle request"})
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-canary-request", Message: "expected one lifecycle request"})
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			var attempt LaunchAttempt
			var err error
			if action == "canary-start" {
				attempt, err = registry.StartBootstrapCanary(request.Context(), request.PathValue("id"), start.RequestID, actor, start.Network)
			} else {
				attempt, err = registry.StopBootstrapCanary(request.Context(), request.PathValue("id"), stop.Force, actor)
			}
			if err != nil {
				writeLifecycleError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, attempt)
		})
	}
}

func writeLifecycleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrMachineNotFound):
		writeMachineError(w, err)
	case errors.Is(err, ErrNetworkUnavailable), errors.Is(err, ErrNetworkConflict), errors.Is(err, ErrNetworkRequest):
		writeNetworkError(w, err)
	case errors.Is(err, ErrHostIdentity):
		writeIdentityError(w, err)
	case errors.Is(err, ErrLaunchReview):
		writeJSON(w, http.StatusConflict, apiError{Code: "launch-inputs-unavailable", Message: "prepare and check the reserved launch inputs first"})
	case errors.Is(err, ErrBaseVerification):
		writeVerificationError(w)
	case errors.Is(err, ErrMachineDestruction):
		writeDestructionReservationError(w)
	case errors.Is(err, ErrBuilderSeal):
		writeJSON(w, http.StatusConflict, apiError{Code: "builder-seal-held", Message: ErrBuilderSeal.Error()})
	case errors.Is(err, ErrLaunchConflict):
		writeJSON(w, http.StatusConflict, apiError{Code: "launch-conflict", Message: "a retained launch or request conflicts; inspect launch records before retry"})
	case errors.Is(err, ErrLaunchMemory):
		writeJSON(w, http.StatusConflict, apiError{Code: "launch-memory-unavailable", Message: refusalDetail(err)})
	case errors.Is(err, ErrLaunchUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, apiError{Code: "launch-observation-required", Message: "inspect retained launch records; activation is never blindly replayed"})
	default:
		// The cause is the one line an operator can act on; the code stays.
		writeJSON(w, http.StatusInternalServerError, stepRefusalError("launch-record-failed", "cannot read or publish a launch operation", err))
	}
}
