package machined

import (
	"errors"
	"net/http"
	"time"
)

func registerLaunchReviewRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/machines/{id}/launch-review", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			writeIdentityError(w, err)
			return
		}
		value := request.URL.Query().Get("network")
		if value != "" && value != "true" && value != "false" {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-network-choice", Message: "network must be true or false"})
			return
		}
		review, err := registry.ReviewLaunch(request.Context(), request.PathValue("id"), value == "true")
		if err != nil {
			if errors.Is(err, ErrLaunchReview) {
				writeJSON(w, http.StatusConflict, apiError{Code: "launch-inputs-unavailable", Message: "prepare and check the reserved machine inputs before launch review"})
				return
			}
			writeIdentityError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, review)
	})
}
