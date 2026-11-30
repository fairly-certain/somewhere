package machined

import (
	"errors"
	"net/http"
)

func registerIdentityRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/identities", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.HostIdentities(request.Context())
		if err != nil {
			writeIdentityError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/identity", func(w http.ResponseWriter, request *http.Request) {
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "identity-takes-no-payload", Message: "account inputs come only from the reserved machine"})
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		identity, err := registry.PrepareHostIdentity(request.Context(), request.PathValue("id"), actor)
		if err != nil {
			writeIdentityError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, identity)
	})
}

func writeIdentityError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrMachineNotFound) {
		writeMachineError(w, err)
		return
	}
	if errors.Is(err, ErrHostIdentity) {
		writeJSON(w, http.StatusConflict, apiError{Code: "host-identity-unavailable", Message: "machine account is unavailable or differs from its reservation; retain it for retry or review"})
		return
	}
	writeJSON(w, http.StatusInternalServerError, apiError{Code: "identity-record-failed", Message: "cannot read or commit machine account reservation"})
}
