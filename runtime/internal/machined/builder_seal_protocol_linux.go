package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerBuilderSealRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/builder-seal-reservations", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.BuilderSealReservations(request.Context())
		if err != nil {
			writeBuilderSealError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	for _, abandon := range []bool{false, true} {
		endpoint := "POST /v1/base-builders/{id}/seal-reservations"
		if abandon {
			endpoint = "POST /v1/builder-seal-reservations/{id}/abandon"
		}
		mux.HandleFunc(endpoint, func(w http.ResponseWriter, request *http.Request) {
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
				writeBuilderSealError(w)
				return
			}
			var body BuilderSealRequest
			var empty struct{}
			var target any = &body
			if abandon {
				target = &empty
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(target); err != nil {
				writeBuilderSealError(w)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeBuilderSealError(w)
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			var item BuilderSealReservation
			var err error
			if abandon {
				item, err = registry.AbandonBuilderSeal(request.Context(), request.PathValue("id"), actor)
			} else if body.StorageLayoutID != "" {
				item, err = registry.ReserveCompleteBuilderSeal(request.Context(), request.PathValue("id"), body.RequestID, body.StorageLayoutID, actor)
			} else {
				item, err = registry.ReserveBuilderSeal(request.Context(), request.PathValue("id"), body.RequestID, actor)
			}
			if err != nil {
				writeBuilderSealError(w)
				return
			}
			writeJSON(w, http.StatusOK, item)
		})
	}
}

func writeBuilderSealError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "builder-seal-conflict", Message: "cannot reserve or abandon builder sealing; inspect its retained boot, storage and command streams"})
}
