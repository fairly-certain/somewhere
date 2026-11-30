package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func writeStorageLayoutError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "storage-layout-incomplete", Message: ErrStorageLayout.Error()})
}

func registerStorageLayoutRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/storage-layouts", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.StorageLayouts(q.Context())
		if err != nil {
			writeStorageLayoutError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/machines/{id}/storage-head", func(w http.ResponseWriter, q *http.Request) {
		head, err := r.StorageHead(q.Context(), q.PathValue("id"))
		if err != nil {
			writeStorageLayoutError(w)
			return
		}
		writeJSON(w, http.StatusOK, head)
	})
	mux.HandleFunc("POST /v1/machines/{id}/storage-layouts", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
			writeStorageLayoutError(w)
			return
		}
		var body StorageLayoutRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeStorageLayoutError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		p, err := r.PublishStorageLayout(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeStorageLayoutError(w)
			return
		}
		writeJSON(w, http.StatusOK, p)
	})
}
