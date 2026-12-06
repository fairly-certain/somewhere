package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerCleanupStageRoutesAll(mux *http.ServeMux, r *Registry) {
	registerCleanupStageRoutes(mux, r, processRetirementSpec)
	registerCleanupStageRoutes(mux, r, fileCleanupSpec)
	registerCleanupStageRoutes(mux, r, networkCleanupSpec)
	registerCleanupStageRoutes(mux, r, storageCleanupSpec)
	registerCleanupStageRoutes(mux, r, accountCleanupSpec)
	registerCleanupStageRoutes(mux, r, machineRetirementSpec)
	registerCleanupStageRoutes(mux, r, memoryCleanupSpec)
}

func registerCleanupStageRoutes[In any, Out any](mux *http.ServeMux, r *Registry, s CleanupStageSpec[In, Out]) {
	onListError := s.OnListError
	if onListError == nil {
		onListError = writeDestructionReservationError
	}
	mux.HandleFunc("GET "+s.ListPath, func(w http.ResponseWriter, q *http.Request) {
		items, err := s.List(r, q.Context())
		if err != nil {
			onListError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	if s.PostRoute == "" {
		return
	}
	mux.HandleFunc("POST "+s.PostRoute, func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.Timeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body In
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := s.Run(r, q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeDestructionReservationError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
