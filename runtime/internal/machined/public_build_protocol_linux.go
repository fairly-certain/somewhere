package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// writePublicBuildError keeps the route's code and message and adds the step
// and cause when the path named them.
func writePublicBuildError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, stepRefusalError("public-build-conflict", ErrPublicBuild.Error(), err, ErrPublicBuild))
}

func publicBuildDeadline(w http.ResponseWriter) error {
	deadline := time.Now().Add(publicBuildTimeout)
	controller := http.NewResponseController(w)
	return errors.Join(controller.SetReadDeadline(deadline), controller.SetWriteDeadline(deadline))
}

var errRequestShape = errors.New("the request body or headers are not the route's shape")

func registerPublicBuildRoutes(mux *http.ServeMux, r *Registry) {
	registerBuilderInspectionRoute(mux, r)
	mux.HandleFunc("GET /v1/public-base-builds", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PublicBuilds(q.Context(), actor)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/public-base-builds", func(w http.ResponseWriter, q *http.Request) {
		var body PublicBuildRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 2*basework.MaxMetadataBytes))
		decoder.DisallowUnknownFields()
		if publicBuildDeadline(w) != nil || decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writePublicBuildError(w, errRequestShape)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ReservePublicBuild(q.Context(), body, actor)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/reusable-builders/{id}/facts", func(w http.ResponseWriter, q *http.Request) {
		var body struct {
			StorageLayoutID string `json:"storage_layout_id"`
		}
		if publicBuildDeadline(w) != nil || readBaseRequest(w, q, &body) != nil {
			writePublicBuildError(w, errRequestShape)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.PublicBuilderFacts(q.Context(), q.PathValue("id"), body.StorageLayoutID, actor)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /v1/public-base-builds/{id}/files", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PublicBuildFiles(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/public-base-builds/{id}/files/{position}", func(w http.ResponseWriter, q *http.Request) {
		position, err := strconv.Atoi(q.PathValue("position"))
		if err != nil || q.Header.Get("Content-Type") != "application/octet-stream" || q.Header.Get("Content-Encoding") != "" || publicBuildDeadline(w) != nil {
			writePublicBuildError(w, errRequestShape)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.TransferPublicBuildFile(q.Context(), q.PathValue("id"), position, q.Body, actor)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	for _, action := range []string{"pin", "run"} {
		mux.HandleFunc("POST /v1/public-base-builds/{id}/"+action, func(w http.ResponseWriter, q *http.Request) {
			var body struct{}
			if publicBuildDeadline(w) != nil || readBaseRequest(w, q, &body) != nil {
				writePublicBuildError(w, errRequestShape)
				return
			}
			actor, _ := q.Context().Value(peerKey{}).(uint32)
			var item any
			var err error
			if action == "pin" {
				item, err = r.PinPublicBuild(q.Context(), q.PathValue("id"), actor)
			} else {
				item, err = r.RunPublicBuild(q.Context(), q.PathValue("id"), actor)
			}
			if err != nil {
				writePublicBuildError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, item)
		})
	}
}
