package machined

import (
	"errors"
	"net/http"
	"time"
)

func writeVerificationError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "base-verification-reserved", Message: ErrBaseVerification.Error()})
}

// refuseVerification writes a verification refusal that names its step and cause.
func refuseVerification(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, verificationRefusal(err))
}

// verificationRequestError names a malformed or misdirected request body.
func verificationRequestError(err error) error {
	return failedAt(verificationStepRequest, errors.Join(errors.New("expected one typed request whose plan comes from the path"), err))
}

func registerBaseVerificationRoutes(mux *http.ServeMux, r *Registry) {
	for _, power := range []struct {
		path string
		stop bool
	}{{"start-clone", false}, {"stop-clone", true}} {
		mux.HandleFunc("POST /v1/base-verifications/{id}/"+power.path, func(w http.ResponseWriter, q *http.Request) {
			if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)) != nil {
				refuseVerification(w, failedAt(verificationStepRequest, errors.New("cannot extend the response deadline")))
				return
			}
			var body BaseVerificationStartRequest
			if err := readBaseRequest(w, q, &body); err != nil || body.PlanID != "" {
				refuseVerification(w, verificationRequestError(err))
				return
			}
			body.PlanID = q.PathValue("id")
			actor, _ := q.Context().Value(peerKey{}).(uint32)
			var item LaunchAttempt
			var err error
			if power.stop {
				item, err = r.StopBaseVerificationClone(q.Context(), body, actor)
			} else {
				item, err = r.StartBaseVerificationClone(q.Context(), body, actor)
			}
			if err != nil {
				refuseVerification(w, err)
				return
			}
			writeJSON(w, http.StatusOK, item)
		})
	}

	mux.HandleFunc("GET /v1/base-verifications", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.BaseVerificationPlans(q.Context())
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/base-verification-boots", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.BaseVerificationBoots(q.Context())
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/base-verifications", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)) != nil {
			refuseVerification(w, failedAt(verificationStepRequest, errors.New("cannot extend the response deadline")))
			return
		}
		var body BaseVerificationRequest
		if err := readBaseRequest(w, q, &body); err != nil {
			refuseVerification(w, verificationRequestError(err))
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.PrepareBaseVerification(q.Context(), body, actor)
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/base-verifications/{id}/boots", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)) != nil {
			refuseVerification(w, failedAt(verificationStepRequest, errors.New("cannot extend the response deadline")))
			return
		}
		var body BaseVerificationBootRequest
		if err := readBaseRequest(w, q, &body); err != nil || body.PlanID != "" {
			refuseVerification(w, verificationRequestError(err))
			return
		}
		body.PlanID = q.PathValue("id")
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ReserveBaseVerificationBoot(q.Context(), body, actor)
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/base-verifications/{id}/abandon", func(w http.ResponseWriter, q *http.Request) {
		var empty struct{}
		if err := readBaseRequest(w, q, &empty); err != nil {
			refuseVerification(w, verificationRequestError(err))
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.AbandonBaseVerification(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/base-verification-boots/{id}/abandon", func(w http.ResponseWriter, q *http.Request) {
		if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)) != nil {
			refuseVerification(w, failedAt(verificationStepRequest, errors.New("cannot extend the response deadline")))
			return
		}
		var empty struct{}
		if err := readBaseRequest(w, q, &empty); err != nil {
			refuseVerification(w, verificationRequestError(err))
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.AbandonBaseVerificationBoot(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			refuseVerification(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
