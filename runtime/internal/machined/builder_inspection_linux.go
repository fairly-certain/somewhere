package machined

import "net/http"

func registerBuilderInspectionRoute(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("POST /v1/reusable-builders/{id}/inspect", func(w http.ResponseWriter, q *http.Request) {
		var body BuilderInspectionRequest
		if readBaseRequest(w, q, &body) != nil {
			writePublicBuildError(w, errRequestShape)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.InspectBuilder(q.Context(), q.PathValue("id"), actor, body.QuitStuckProgram)
		if err != nil {
			writePublicBuildError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
