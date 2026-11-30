package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func readBaseRequest(w http.ResponseWriter, request *http.Request, value any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrBaseGeneration
	}
	return nil
}

func writeBaseError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "base-candidate-unavailable", Message: "cannot register or clone this base candidate; inspect its retained source and request"})
}

func registerBaseGenerationRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/base-generations", func(w http.ResponseWriter, request *http.Request) {
		items, err := r.BaseGenerations(request.Context())
		if err != nil {
			writeBaseError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/base-generations", func(w http.ResponseWriter, request *http.Request) {
		var body BaseGenerationRequest
		if readBaseRequest(w, request, &body) != nil {
			writeBaseError(w)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := r.PrepareBaseGeneration(request.Context(), body, actor)
		if err != nil {
			writeBaseError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/base-generations/{id}/verification-clones", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout + 4*launchTimeout)); err != nil {
			writeBaseError(w)
			return
		}
		var body VerificationCloneRequest
		if readBaseRequest(w, request, &body) != nil || body.GenerationID != "" {
			writeBaseError(w)
			return
		}
		body.GenerationID = request.PathValue("id")
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		item, err := r.CreateVerificationClone(request.Context(), body, actor)
		if err != nil {
			writeBaseError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
