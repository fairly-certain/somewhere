package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerDestructionReservationRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/machine-destruction-reservations", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.DestructionReservations(request.Context())
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	for _, abandon := range []bool{false, true} {
		endpoint := "POST /v1/machines/{id}/destruction-reservations"
		if abandon {
			endpoint = "POST /v1/machine-destruction-reservations/{id}/abandon"
		}
		mux.HandleFunc(endpoint, func(w http.ResponseWriter, request *http.Request) {
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
				writeDestructionReservationError(w)
				return
			}
			var body DestructionReservationRequest
			var empty struct{}
			var target any = &body
			if abandon {
				target = &empty
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(target); err != nil {
				writeDestructionReservationError(w)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeDestructionReservationError(w)
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			var item MachineDestructionReservation
			var err error
			if abandon {
				item, err = registry.AbandonMachineDestruction(request.Context(), request.PathValue("id"), actor)
			} else {
				item, err = registry.ReserveMachineDestruction(request.Context(), request.PathValue("id"), body.RequestID, actor)
			}
			if err != nil {
				writeDestructionRefusal(w, err)
				return
			}
			writeJSON(w, http.StatusOK, item)
		})
	}
}

const destructionConflictMessage = "cannot reserve or abandon destruction preparation; inspect active work and retained reservations"

func writeDestructionReservationError(w http.ResponseWriter) {
	writeDestructionRefusal(w, nil)
}

// writeDestructionRefusal keeps the compatible code. A machine that backs a
// live generation gets its own code and names the generation in the detail.
func writeDestructionRefusal(w http.ResponseWriter, err error) {
	var backing *baseBacking
	if errors.As(err, &backing) {
		writeJSON(w, http.StatusConflict, apiError{Code: "machine-backs-generation", Message: ErrBaseBacking.Error(), Detail: flattenRefusal(err, ErrMachineDestruction)})
		return
	}
	// A destruction retires the machine's captures first, and one a standing clone
	// still needs refuses it with the capture's own code.
	var capture *CaptureRefusal
	if errors.As(err, &capture) {
		writeJSON(w, http.StatusConflict, apiError{Code: capture.Code, Message: capture.Message})
		return
	}
	writeJSON(w, http.StatusConflict, apiError{Code: "machine-destruction-conflict", Message: destructionConflictMessage})
}
