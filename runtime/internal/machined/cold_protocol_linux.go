package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerColdMachineRoutes(mux *http.ServeMux, registry *Registry) {
	for _, action := range []string{"create", "start", "stop"} {
		endpoint := "POST /v1/machines/{id}/" + action
		if action == "create" {
			endpoint = "POST /v1/machines/create"
		}
		mux.HandleFunc(endpoint, func(w http.ResponseWriter, request *http.Request) {
			timeout := coldMachineTimeout
			if action == "stop" {
				timeout = launchTimeout
			}
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout)); err != nil {
				writeLifecycleError(w, err)
				return
			}
			var create DefineMachineRequest
			var start MachineStartRequest
			var stop CanaryStopRequest
			var target any = &create
			switch action {
			case "start":
				target = &start
			case "stop":
				target = &stop
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 16<<10))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(target); err != nil {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-cold-machine-request", Message: "expected a typed cold machine request"})
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-cold-machine-request", Message: "expected one cold machine request"})
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			var result any
			var err error
			switch action {
			case "create":
				result, err = registry.CreateMachine(request.Context(), create, actor)
			case "start":
				result, err = registry.StartMachine(request.Context(), request.PathValue("id"), start.RequestID, actor)
			case "stop":
				result, err = registry.StopMachine(request.Context(), request.PathValue("id"), stop.Force, actor)
			}
			if action == "start" && errors.Is(err, errColdNetworkEpoch) {
				writeJSON(w, http.StatusConflict, apiError{Code: "network-recovery-required", Message: err.Error()})
				return
			}
			if err != nil && action == "stop" {
				writeMachineStopError(w, err)
				return
			}
			if err != nil {
				writeColdMachineError(w, err)
				return
			}
			if action != "create" {
				// A started machine bound to a broker channel reaches it at once, and
				// a stopped one's relay closes, without waiting for the supervisor.
				_ = registry.SyncBrokerRelays(request.Context())
			}
			writeJSON(w, http.StatusOK, result)
		})
	}
}

// writeMachineStopError keeps the lifecycle codes and adds the step and detail
// to every machine stop refusal.
func writeMachineStopError(w http.ResponseWriter, err error) {
	generic := []error{ErrLaunchConflict, ErrLaunchUnavailable, ErrSuspension, ErrResume}
	switch {
	case errors.Is(err, ErrMachineNotFound):
		writeMachineError(w, err)
	case errors.Is(err, ErrResume):
		writeJSON(w, http.StatusConflict, stepRefusalError("wake-in-progress", "the machine's wake has passed the point where a stop can release it", err, generic...))
	case errors.Is(err, ErrSuspension):
		writeJSON(w, http.StatusConflict, stepRefusalError("machine-suspended", "the machine is suspended; wake it or retire its saved state", err, generic...))
	case errors.Is(err, ErrLaunchConflict):
		writeJSON(w, http.StatusConflict, stepRefusalError("launch-conflict", "a retained launch or request conflicts; inspect launch records before retry", err, generic...))
	case errors.Is(err, ErrLaunchUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, stepRefusalError("launch-observation-required", "inspect retained launch records; activation is never blindly replayed", err, generic...))
	default:
		writeJSON(w, http.StatusInternalServerError, stepRefusalError("launch-record-failed", "cannot read or publish a launch operation", err, generic...))
	}
}

func writeColdMachineError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRootRestore):
		writeJSON(w, http.StatusConflict, apiError{Code: "root-restore-incomplete", Message: ErrRootRestore.Error()})
	case errors.Is(err, ErrGuestIdentity):
		writeJSON(w, http.StatusConflict, apiError{Code: "guest-identity-inspection", Message: ErrGuestIdentity.Error()})
	case errors.Is(err, ErrInvalidDefinition), errors.Is(err, ErrDefinitionConflict), errors.Is(err, ErrDefinitionArtifacts), errors.Is(err, ErrMachineNotFound):
		writeMachineError(w, err)
	case errors.Is(err, ErrStorageRequest), errors.Is(err, ErrStorageConflict), errors.Is(err, ErrStorageUnavailable):
		writeStorageError(w, err)
	default:
		writeLifecycleError(w, err)
	}
}
