package machined

import (
	"net/http"
)

func registerBootLogRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/launches/{id}/boot-log", func(w http.ResponseWriter, request *http.Request) {
		result, err := registry.BootLog(request.Context(), request.PathValue("id"))
		if err != nil {
			// Console bytes, paths and underlying errors may be sensitive.
			writeJSON(w, http.StatusConflict, apiError{Code: "boot-log-unavailable", Message: "cannot read the private retained boot log"})
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}
