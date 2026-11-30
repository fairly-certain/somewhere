package machined

import (
	"net/http"
)

func registerGuestIdentityRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/guest-identity-boots", func(w http.ResponseWriter, request *http.Request) {
		items, err := r.GuestIdentityBoots(request.Context())
		if err != nil {
			writeJSON(w, http.StatusConflict, apiError{Code: "guest-identity-unavailable", Message: "cannot read checked guest identity activations"})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
}
