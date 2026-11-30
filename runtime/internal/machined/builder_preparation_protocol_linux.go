package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

func registerBuilderPreparationRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/builder-seal-preparations", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.BuilderSealPreparations(request.Context())
		if err != nil {
			writePreparationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/builder-seal-reservations/{id}/prepare-application", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(applicationBuilderPreparationTimeout)); err != nil {
			writePreparationError(w, err)
			return
		}
		var inputs baseseal.Inputs
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 2*baseseal.MaxPayloadBytes))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&inputs); err != nil {
			writePreparationError(w, errors.Join(ErrBuilderPreparation, errors.New("the request body is not a sealing inputs document"), err))
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writePreparationError(w, errors.Join(ErrBuilderPreparation, errors.New("the request body has trailing content"), err))
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := registry.PrepareApplicationBuilderSeal(request.Context(), request.PathValue("id"), inputs, actor)
		if err != nil {
			writePreparationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/builder-seal-reservations/{id}/prepare", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(builderPreparationTimeout)); err != nil {
			writePreparationError(w, err)
			return
		}
		var empty struct{}
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&empty); err != nil {
			writePreparationError(w, err)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writePreparationError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := registry.PrepareBuilderSeal(request.Context(), request.PathValue("id"), actor)
		if err != nil {
			writePreparationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

// writePreparationError keeps the route's code and message and adds the
// cause as its detail when the path named one.
func writePreparationError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, stepRefusalError("builder-preparation-incomplete", ErrBuilderPreparation.Error(), err, ErrBuilderPreparation))
}
