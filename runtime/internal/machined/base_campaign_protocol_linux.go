package machined

import (
	"errors"
	"net/http"
	"time"
)

func registerBaseCampaignRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/base-campaigns", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.BaseCampaignCertificates(q.Context())
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/base-campaigns", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(diskPrepareTimeout)) != nil {
			refuseVerification(w, failedAt(campaignStepRequest, errors.New("cannot extend the response deadline")))
			return
		}
		var body BaseCampaignRequest
		if err := readBaseRequest(w, q, &body); err != nil {
			refuseVerification(w, failedAt(campaignStepRequest, errors.Join(errors.New("expected one typed campaign request"), err)))
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CertifyBaseCampaign(q.Context(), body, actor)
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
