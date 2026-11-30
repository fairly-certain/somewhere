package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerProcessRetirementRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-process-retirements", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.ProcessRetirements(q.Context())
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machine-destruction-reservations/{id}/retire-processes", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body ProcessRetirementRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.RetireMachineProcesses(q.Context(), q.PathValue("id"), body.RequestID, actor, body.Force)
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
