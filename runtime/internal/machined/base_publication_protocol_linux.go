package machined

import (
	"errors"
	"net/http"
	"time"
)

func writeBasePublicationError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, publicationRefusal(err))
}

func registerBasePublicationRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/application-base", func(w http.ResponseWriter, q *http.Request) {
		head, err := r.ApplicationBase(q.Context())
		if err != nil {
			writeBasePublicationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, head)
	})
	mux.HandleFunc("GET /v1/application-bases", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.BasePublications(q.Context())
		if err != nil {
			writeBasePublicationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/application-bases", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout)) != nil {
			writeBasePublicationError(w, failedAt(publicationStepRequest, errors.New("cannot extend the response deadline")))
			return
		}
		var body BasePublicationRequest
		if err := readBaseRequest(w, q, &body); err != nil {
			writeBasePublicationError(w, failedAt(publicationStepRequest, errors.Join(errors.New("expected one typed publication request"), err)))
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.PublishApplicationBase(q.Context(), body, actor)
		if err != nil {
			writeBasePublicationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
