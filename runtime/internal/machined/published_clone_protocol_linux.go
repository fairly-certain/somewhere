package machined

import (
	"net/http"
	"time"
)

func registerPublishedCloneRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("POST /v1/application-bases/{id}/clones", func(w http.ResponseWriter, q *http.Request) {
		fail := func() {
			writeJSON(w, http.StatusConflict, apiError{Code: "published-clone-incomplete", Message: ErrGenerationClone.Error()})
		}
		var body PublicationCloneRequest
		if readBaseRequest(w, q, &body) != nil || body.PublicationID != q.PathValue("id") || validatePublicationCloneRequest(body) != nil {
			fail()
			return
		}
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout+4*launchTimeout)) != nil {
			fail()
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CloneApplicationBase(q.Context(), body, actor)
		if err != nil {
			writeGenerationCloneRefusal(w, "published-clone-incomplete", err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
