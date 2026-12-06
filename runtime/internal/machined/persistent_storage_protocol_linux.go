package machined

import "net/http"

func registerPersistentStorageRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machines/{id}/persistent-storage", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.PersistentStorage(q.Context(), q.PathValue("id"))
		if err != nil {
			writeStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
