package machined

import (
	"errors"
	"net/http"
)

func registerPersistentStorageRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machines/{id}/persistent-storage", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.PersistentStorage(q.Context(), q.PathValue("id"))
		if err != nil {
			if errors.Is(err, ErrPersistentStorage) {
				writeJSON(w, http.StatusConflict, apiError{Code: "portable-export-incomplete", Message: "portable export refused or incomplete; retain source and staging, inspect the export record and retry the same request"})
				return
			}
			writeStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
