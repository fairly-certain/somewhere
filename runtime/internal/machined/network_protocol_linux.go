package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerNetworkRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/network/resolver/plan", func(w http.ResponseWriter, request *http.Request) {
		plan, err := registry.NetworkResolverPlan(request.Context())
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
	})
	mux.HandleFunc("POST /v1/network/resolver", func(w http.ResponseWriter, request *http.Request) {
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeNetworkError(w, ErrNetworkRequest)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkSetupTimeout)); err != nil {
			writeNetworkError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		record, err := registry.EnsureNetworkResolver(request.Context(), actor)
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, record)
	})
	mux.HandleFunc("GET /v1/network/firewall/plan", func(w http.ResponseWriter, request *http.Request) {
		plan, err := registry.NetworkFirewallPlan(request.Context())
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
	})
	mux.HandleFunc("POST /v1/network/firewall", func(w http.ResponseWriter, request *http.Request) {
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeNetworkError(w, ErrNetworkRequest)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkSetupTimeout)); err != nil {
			writeNetworkError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		result, err := registry.EnsureNetworkFirewall(request.Context(), actor)
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("GET /v1/network/services/plan", func(w http.ResponseWriter, request *http.Request) {
		plan, err := registry.NetworkServicePlan(request.Context())
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
	})
	mux.HandleFunc("POST /v1/network/services", func(w http.ResponseWriter, request *http.Request) {
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeNetworkError(w, ErrNetworkRequest)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkSetupTimeout)); err != nil {
			writeNetworkError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		result, err := registry.EnsureNetworkService(request.Context(), actor)
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("GET /v1/network", func(w http.ResponseWriter, request *http.Request) {
		result, err := registry.NetworkInventory(request.Context())
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	for _, operation := range []string{"plan", "initialise"} {
		mux.HandleFunc("POST /v1/network/"+operation, func(w http.ResponseWriter, request *http.Request) {
			var spec *NetworkRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&spec); err != nil || spec == nil {
				writeNetworkError(w, ErrNetworkRequest)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeNetworkError(w, ErrNetworkRequest)
				return
			}
			if operation == "plan" {
				plan, err := registry.NetworkPlan(request.Context(), *spec)
				if err != nil {
					writeNetworkError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, plan)
				return
			}
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkSetupTimeout)); err != nil {
				writeNetworkError(w, err)
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			topology, err := registry.InitialiseNetwork(request.Context(), *spec, actor)
			if err != nil {
				writeNetworkError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, topology)
		})
	}
	mux.HandleFunc("POST /v1/machines/{id}/network-lease", func(w http.ResponseWriter, request *http.Request) {
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeNetworkError(w, ErrNetworkRequest)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(networkSetupTimeout)); err != nil {
			writeNetworkError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		lease, err := registry.PrepareNetworkLease(request.Context(), request.PathValue("id"), actor)
		if err != nil {
			writeNetworkError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, lease)
	})
}

func writeNetworkError(w http.ResponseWriter, err error) {
	status, result := http.StatusInternalServerError, apiError{Code: "network-operation-failed", Message: "network setup did not complete; preserve its ownership journal and links for retry"}
	switch {
	case errors.Is(err, ErrMachineNotFound):
		writeMachineError(w, err)
		return
	case errors.Is(err, ErrHostIdentity):
		writeIdentityError(w, err)
		return
	case errors.Is(err, ErrNetworkRequest):
		status, result = http.StatusBadRequest, apiError{Code: "invalid-network-request", Message: err.Error()}
	case errors.Is(err, ErrNetworkConflict):
		status, result = http.StatusConflict, apiError{Code: "network-intent-conflict", Message: err.Error()}
	case errors.Is(err, ErrNetworkUnavailable):
		status, result = http.StatusServiceUnavailable, apiError{Code: "network-unavailable", Message: err.Error()}
	}
	writeJSON(w, status, result)
}
