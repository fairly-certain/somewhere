package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerGenerationExportRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/disk-generations/{id}/portable-export-review", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.ReviewDiskGenerationExport(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/disk-generations/{id}/portable-exports", func(w http.ResponseWriter, q *http.Request) {
		var body PortableExportRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || !importIDPattern.MatchString(body.RequestID) {
			writePortableExportError(w, ErrStorageRequest)
			return
		}
		source, err := r.diskGeneration(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		var bytes int64
		for _, volume := range source.Layout.Storage.Volumes {
			bytes += volume.Bytes
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(rootRestoreTimeout(2*bytes + 128<<30))); err != nil {
			writePortableExportError(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ExportDiskGeneration(q.Context(), source.ID, body.RequestID, actor)
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
