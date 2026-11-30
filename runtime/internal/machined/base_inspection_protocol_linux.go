package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// writeBaseInspectionError keeps the route's code and message and adds the
// cause as its detail when the path named one.
func writeBaseInspectionError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, stepRefusalError("base-inspection-incomplete", baseverify.ErrInspection.Error(), err, baseverify.ErrInspection))
}

func registerBaseInspectionRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/base-inspections", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.BaseInspections(q.Context())
		if err != nil {
			writeBaseInspectionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/base-verification-boots/{id}/inspect", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(baseInspectionTimeout)) != nil {
			writeBaseInspectionError(w, errors.New("the response deadline could not be set"))
			return
		}
		var empty struct{}
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if err := d.Decode(&empty); err != nil {
			writeBaseInspectionError(w, errors.Join(errors.New("the request body is not an empty document"), err))
			return
		}
		if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeBaseInspectionError(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		s, err := r.InspectBaseVerificationBoot(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writeBaseInspectionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
}
