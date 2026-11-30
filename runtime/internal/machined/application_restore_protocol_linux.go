package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func registerApplicationRestoreRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/application-restores", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.ApplicationRestores(q.Context(), actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/portable-restores/{id}/application", func(w http.ResponseWriter, q *http.Request) {
		var body struct{}
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writePortableRestoreError(w, ErrStorageRequest)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.AdmitApplicationRestore(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writePortableRestoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
