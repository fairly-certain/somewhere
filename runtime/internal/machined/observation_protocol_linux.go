package machined

import (
	"errors"
	"net/http"
	"net/url"
	"time"
)

func registerObservationRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/observations", func(w http.ResponseWriter, request *http.Request) {
		machine, err := observationQuery(request.URL.RawQuery)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-observation-machine", Message: "machine must be one 32-character lowercase hexadecimal machine ID"})
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(observationTimeout + time.Second)); err != nil {
			writeLifecycleError(w, err)
			return
		}
		var result MachineObservations
		if machine == "" {
			result, err = registry.ObserveMachines(request.Context())
		} else {
			result, err = registry.ObserveMachine(request.Context(), machine)
		}
		if err != nil {
			// The detail tells a caller that left, a read that ran out of time and a
			// journal that failed its checks apart in the runtime's log.
			detail := err.Error()
			if request.Context().Err() != nil {
				detail = "the caller left before the read completed: " + detail
			}
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "machine-observation-failed", Message: "cannot read runtime machine observations", Detail: detail})
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}

var errObservationQuery = errors.New("invalid observation query")

// observationQuery accepts no parameter, or one machine ID and nothing else.
func observationQuery(raw string) (string, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return "", errObservationQuery
	}
	for key, values := range query {
		if key != "machine" || len(values) != 1 {
			return "", errObservationQuery
		}
	}
	machine, filtered := query["machine"]
	if filtered && !importIDPattern.MatchString(machine[0]) {
		return "", errObservationQuery
	}
	return query.Get("machine"), nil
}
