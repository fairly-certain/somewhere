package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerBuilderCaptureRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/builder-seal-captures", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.BuilderSealCaptures(request.Context())
		if err != nil {
			writeCaptureError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/builder-seal-reservations/{id}/capture", func(w http.ResponseWriter, request *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeCaptureError(w)
			return
		}
		var body BuilderCaptureRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			writeCaptureError(w)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeCaptureError(w)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		var item BuilderSealCapture
		var err error
		if body.StorageLayoutID != "" {
			item, err = registry.CaptureCompleteBuilderSeal(request.Context(), request.PathValue("id"), body.StorageLayoutID, actor)
		} else {
			item, err = registry.CaptureBuilderSeal(request.Context(), request.PathValue("id"), actor)
		}
		if err != nil {
			writeCaptureError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func writeCaptureError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "builder-capture-incomplete", Message: ErrBuilderCapture.Error()})
}
