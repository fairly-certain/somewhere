package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerMachineRetirementRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-retirements", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.MachineRetirements(q.Context())
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machine-account-cleanups/{id}/retirement", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(accountCleanupTimeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body MachineRetirementRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.RetireMachine(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
