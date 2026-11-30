package machined

import (
	"net/http"
)

func registerExitStatusRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/launches/{id}/exit-status", func(w http.ResponseWriter, request *http.Request) {
		result, err := registry.ExitStatus(request.Context(), request.PathValue("id"))
		if err != nil {
			writeJSON(w, http.StatusConflict, apiError{Code: "exit-status-unavailable", Message: "cannot read the retained VM exit receipt"})
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}
