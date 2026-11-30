package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerCheckpointRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/root-checkpoints", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.RootCheckpoints(request.Context())
		if err != nil {
			writeStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/root-checkpoints", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeStorageError(w, err)
			return
		}
		var body RootCheckpointRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := registry.CheckpointRoot(request.Context(), request.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
