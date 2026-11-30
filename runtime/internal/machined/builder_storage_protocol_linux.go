package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// reusableImageRefusal keeps the historical code and advice. Its detail says
// how the image differs from the runtime's recipe, naming the digests.
const reusableImageRefusal = "; rebuild with sw host runtime build-image, verify and import its approved digest"

func registerBuilderStorageRoutes(mux *http.ServeMux, r *Registry) {
	fail := func(w http.ResponseWriter, err error) {
		if errors.Is(err, runtimeimage.ErrReusableImage) {
			writeJSON(w, http.StatusConflict, stepRefusalError("reusable-image-rejected", runtimeimage.ErrReusableImage.Error()+reusableImageRefusal, err, ErrBuilderStorage, runtimeimage.ErrReusableImage))
			return
		}
		writeJSON(w, http.StatusConflict, stepRefusalError("builder-storage-incomplete", ErrBuilderStorage.Error(), err, ErrBuilderStorage))
	}
	mux.HandleFunc("GET /v1/builder-storage", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.BuilderStorages(q.Context(), actor)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/builder-storage", func(w http.ResponseWriter, q *http.Request) {
		var body BuilderStorageRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 8192))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			fail(w, failedAt(builderStepRequest, errors.New("expected one typed builder storage request")))
			return
		}
		if err := validateBuilderStorageRequest(body); err != nil {
			fail(w, failedAt(builderStepRequest, err))
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(builderStorageTimeout)); err != nil {
			fail(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CreateBuilderStorage(q.Context(), body, actor)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
