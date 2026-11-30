package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerRootRestoreRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/root-restores", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.RootRestores(request.Context())
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/machines/{id}/root-restore-review/{checkpoint}", func(w http.ResponseWriter, request *http.Request) {
		item, err := registry.ReviewRootRestore(request.Context(), request.PathValue("id"), request.PathValue("checkpoint"))
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/machines/{id}/root-restores", func(w http.ResponseWriter, request *http.Request) {
		var body RootRestoreRequest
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
		_, root, _, err := registry.rootRestoreInputs(request.Context(), request.PathValue("id"), body.CheckpointID)
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(rootRestoreTimeout(root.CapacityBytes))); err != nil {
			writeStorageError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := registry.RestoreRoot(request.Context(), request.PathValue("id"), body.CheckpointID, body.RequestID, actor)
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/root-restores/{id}/abandon", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeStorageError(w, err)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), checkpointTimeout)
		defer cancel()
		request = request.WithContext(ctx)
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(new(struct{})); err != nil {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := registry.AbandonRootRestore(request.Context(), request.PathValue("id"), actor)
		if err != nil {
			writeColdMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
