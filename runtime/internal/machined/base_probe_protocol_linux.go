package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

func writeBaseProbeError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "base-probe-incomplete", Message: baseverify.ErrInspection.Error()})
}

// refuseBaseProbe keeps the probe routes' code and message and adds the
// refusing step and its cause.
func refuseBaseProbe(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusConflict, stepRefusalError("base-probe-incomplete", baseverify.ErrInspection.Error(), err, baseverify.ErrInspection, ErrBaseVerification))
}

func registerBaseProbeRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/base-probe-challenges", func(w http.ResponseWriter, q *http.Request) {
		s, err := r.BaseProbeChallenges(q.Context())
		if err != nil {
			writeBaseProbeError(w)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("GET /v1/base-probes", func(w http.ResponseWriter, q *http.Request) {
		s, err := r.BaseProbes(q.Context())
		if err != nil {
			writeBaseProbeError(w)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("GET /v1/base-verification-releases", func(w http.ResponseWriter, q *http.Request) {
		s, err := r.BaseVerificationReleases(q.Context())
		if err != nil {
			writeBaseProbeError(w)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	for _, operation := range []string{"probe", "release"} {
		mux.HandleFunc("POST /v1/base-verification-boots/{id}/"+operation, func(w http.ResponseWriter, q *http.Request) {
			if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(baseInspectionTimeout)) != nil {
				writeBaseProbeError(w)
				return
			}
			var empty struct{}
			d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
			d.DisallowUnknownFields()
			if d.Decode(&empty) != nil {
				writeBaseProbeError(w)
				return
			}
			if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeBaseProbeError(w)
				return
			}
			actor, _ := q.Context().Value(peerKey{}).(uint32)
			if operation == "probe" {
				s, err := r.ProbeBaseVerificationBoot(q.Context(), q.PathValue("id"), actor)
				if err != nil {
					refuseBaseProbe(w, err)
					return
				}
				writeJSON(w, http.StatusOK, s)
			} else {
				s, err := r.ReleaseBaseVerificationBoot(q.Context(), q.PathValue("id"), actor)
				if err != nil {
					refuseBaseProbe(w, err)
					return
				}
				writeJSON(w, http.StatusOK, s)
			}
		})
	}
}
