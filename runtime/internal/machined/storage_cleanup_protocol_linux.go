package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerStorageCleanupRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-storage-cleanups", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.StorageCleanups(q.Context())
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machine-network-cleanups/{id}/storage-cleanup", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(storageCleanupTimeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body StorageCleanupRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CleanupMachineStorage(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
