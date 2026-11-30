package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerNetworkCleanupRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-network-cleanups", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.NetworkCleanups(q.Context())
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machine-file-cleanups/{id}/network-cleanup", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkCleanupTimeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body NetworkCleanupRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CleanupMachineNetwork(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
