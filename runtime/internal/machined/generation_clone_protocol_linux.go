package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// writeGenerationCloneRefusal keeps the compatible code and message and adds
// the clone step that failed and its cause.
func writeGenerationCloneRefusal(w http.ResponseWriter, code string, err error) {
	writeJSON(w, http.StatusConflict, stepRefusalError(code, ErrGenerationClone.Error(), err, ErrGenerationClone, ErrDiskGeneration))
}

func registerGenerationCloneRoutes(mux *http.ServeMux, r *Registry) {
	fail := func(w http.ResponseWriter, err error) {
		writeGenerationCloneRefusal(w, "generation-clone-incomplete", err)
	}
	mux.HandleFunc("GET /v1/generation-clones", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.GenerationClones(q.Context(), actor)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/generation-clones", func(w http.ResponseWriter, q *http.Request) {
		var body GenerationCloneRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			fail(w, failedAt(cloneStepRequest, errors.New("expected one typed clone request")))
			return
		}
		if err := validateGenerationCloneRequest(body); err != nil {
			fail(w, failedAt(cloneStepRequest, err))
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout + 4*launchTimeout)); err != nil {
			fail(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CloneDiskGeneration(q.Context(), body, actor)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
