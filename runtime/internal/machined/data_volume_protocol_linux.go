package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func writeDataVolumeError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "data-volume-incomplete", Message: ErrDataVolume.Error()})
}

func registerDataVolumeRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/data-volumes", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.DataVolumes(q.Context())
		if err != nil {
			writeDataVolumeError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/data-volumes", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout)); err != nil {
			writeDataVolumeError(w)
			return
		}
		var body DataVolumeRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeDataVolumeError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.PrepareDataVolume(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeDataVolumeError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
