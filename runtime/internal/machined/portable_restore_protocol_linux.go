package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerPortableRestoreRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/portable-restores", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PortableRestores(q.Context(), actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/portable-imports/{id}/restore-review", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ReviewPortableRestore(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/portable-restores", func(w http.ResponseWriter, q *http.Request) {
		var request PortableRestoreRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writePortableRestoreError(w, ErrStorageRequest)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		review, err := r.ReviewPortableRestore(q.Context(), request.ImportID, actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(rootRestoreTimeout(4 * review.RequiredHostBytes))); err != nil {
			writePortableRestoreError(w, err)
			return
		}
		item, err := r.RestorePortableBackup(q.Context(), request, actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/portable-restores/{id}/stop", func(w http.ResponseWriter, q *http.Request) {
		var body struct {
			Force bool `json:"force"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writePortableRestoreError(w, ErrStorageRequest)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
			writePortableRestoreError(w, err)
			return
		}
		item, err := r.StopPortableRestore(q.Context(), q.PathValue("id"), actor, body.Force)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func writePortableRestoreError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrDefinitionConflict) {
		writeJSON(w, http.StatusConflict, apiError{Code: "machine-definition-conflict", Message: ErrDefinitionConflict.Error()})
		return
	}
	status := http.StatusConflict
	if errors.Is(err, ErrStorageRequest) {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, apiError{Code: "portable-restoration-incomplete", Message: ErrPortableRestore.Error()})
}
