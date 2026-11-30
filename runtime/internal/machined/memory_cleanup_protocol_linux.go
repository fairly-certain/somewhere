package machined

import (
	"net/http"
)

func registerMemoryCleanupRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-memory-cleanups", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.MemoryCleanups(q.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "machine-memory-cleanup-read-failed", Message: "cannot read memory cleanup history"})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
}
