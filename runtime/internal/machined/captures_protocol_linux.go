package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// writeMachineCaptureError keeps a typed refusal's code and message. Any other failure
// is the generic retained refusal with its flattened cause.
func writeMachineCaptureError(w http.ResponseWriter, err error) {
	var refusal *CaptureRefusal
	if errors.As(err, &refusal) {
		status := http.StatusConflict
		switch refusal.Code {
		case "capture-invalid":
			status = http.StatusBadRequest
		case "capture-unknown", "capture-unknown-machine":
			status = http.StatusNotFound
		}
		writeJSON(w, status, apiError{Code: refusal.Code, Message: refusal.Message})
		return
	}
	writeJSON(w, http.StatusConflict, apiError{Code: "capture-incomplete", Message: ErrCapture.Error(), Detail: flattenRefusal(err, ErrCapture, ErrDiskGeneration, ErrStorageLayout, ErrGenerationRetirement)})
}

func decodeCaptureBody(w http.ResponseWriter, q *http.Request, target any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		writeJSON(w, http.StatusBadRequest, apiError{Code: "capture-invalid", Message: "expected one typed capture request"})
		return false
	}
	return true
}

func registerCaptureRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("PUT /v1/machines/{id}/broker-channel", func(w http.ResponseWriter, q *http.Request) {
		var body BrokerChannelRequest
		if !decodeCaptureBody(w, q, &body) {
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.SetBrokerChannel(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		if err := r.SyncBrokerRelays(q.Context()); err != nil {
			writeJSON(w, http.StatusConflict, apiError{Code: "broker-channel-relay", Message: "the channel is bound and its relay did not open", Detail: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /v1/captures", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.Captures(q.Context(), actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/capture-restores", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.CaptureRestores(q.Context(), actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/captures", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout + launchTimeout)); err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		var body CaptureRequest
		if !decodeCaptureBody(w, q, &body) {
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CaptureMachine(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/captures/{id}/restores", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout + launchTimeout)); err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		var body CaptureRestoreRequest
		if !decodeCaptureBody(w, q, &body) {
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.RestoreCapture(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/captures/{id}/retirement", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		var body CaptureRetireRequest
		if !decodeCaptureBody(w, q, &body) {
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.RetireCapture(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeMachineCaptureError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
