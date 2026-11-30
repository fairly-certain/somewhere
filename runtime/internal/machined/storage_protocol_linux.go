package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerStorageRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/storage", func(w http.ResponseWriter, request *http.Request) {
		status, err := registry.StorageStatus(request.Context())
		if err != nil {
			writeStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, status)
	})
	for _, operation := range []string{"plan", "initialise"} {
		mux.HandleFunc("POST /v1/storage/"+operation, func(w http.ResponseWriter, request *http.Request) {
			var spec StorageRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&spec); err != nil {
				writeStorageError(w, ErrStorageRequest)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeStorageError(w, ErrStorageRequest)
				return
			}
			if err := validateStorageRequest(spec); err != nil {
				writeStorageError(w, err)
				return
			}
			if operation == "plan" {
				plan, err := registry.StoragePlan(request.Context(), spec)
				if err != nil {
					writeStorageError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, plan)
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(storageSetupTimeout)); err != nil {
				writeStorageError(w, err)
				return
			}
			store, err := registry.InitialiseStorage(request.Context(), spec, actor)
			if err != nil {
				writeStorageError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, store)
		})
	}
}

func writeStorageError(w http.ResponseWriter, err error) {
	status, result := http.StatusInternalServerError, apiError{Code: "storage-operation-failed", Message: "owned storage setup did not complete; inspect storage status and preserve its backing file"}
	switch {
	case errors.Is(err, ErrStorageRequest):
		status, result = http.StatusBadRequest, apiError{Code: "invalid-storage-request", Message: err.Error()}
	case errors.Is(err, ErrStorageConflict):
		status, result = http.StatusConflict, apiError{Code: "storage-intent-conflict", Message: err.Error()}
	case errors.Is(err, ErrStorageUnavailable):
		status, result = http.StatusServiceUnavailable, apiError{Code: "storage-unavailable", Message: err.Error()}
	}
	writeJSON(w, status, result)
}
