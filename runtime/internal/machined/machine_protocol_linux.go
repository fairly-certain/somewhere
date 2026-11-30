package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func registerMachineRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/machines", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.Machines(request.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "machine-read-failed", Message: "cannot read runtime machine definitions"})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/machines/{id}", func(w http.ResponseWriter, request *http.Request) {
		machine, err := registry.Machine(request.Context(), request.PathValue("id"))
		if err != nil {
			writeMachineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, machine)
	})
	for _, endpoint := range []string{"/v1/machines", "/v1/base-builders"} {
		mux.HandleFunc("POST "+endpoint, func(w http.ResponseWriter, request *http.Request) {
			var definition DefineMachineRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 16<<10))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&definition); err != nil {
				writeMachineError(w, ErrInvalidDefinition)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				writeMachineError(w, ErrInvalidDefinition)
				return
			}
			actor, _ := request.Context().Value(peerKey{}).(uint32)
			var receipt MachineReceipt
			var err error
			if endpoint == "/v1/base-builders" {
				receipt, err = registry.DefineBaseBuilder(request.Context(), definition, actor)
			} else {
				receipt, err = registry.DefineMachine(request.Context(), definition, actor)
			}
			if err != nil {
				writeMachineError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, receipt)
		})
	}
}

func writeMachineError(w http.ResponseWriter, err error) {
	status, result := http.StatusInternalServerError, apiError{Code: "machine-record-failed", Message: "cannot read or commit runtime machine definition"}
	switch {
	case errors.Is(err, ErrInvalidDefinition):
		status, result = http.StatusBadRequest, apiError{Code: "invalid-machine-definition", Message: err.Error()}
	case errors.Is(err, ErrDefinitionConflict):
		status, result = http.StatusConflict, apiError{Code: "machine-definition-conflict", Message: err.Error()}
	case errors.Is(err, ErrDefinitionArtifacts):
		status, result = http.StatusUnprocessableEntity, apiError{Code: "machine-artifacts-unavailable", Message: err.Error()}
	case errors.Is(err, ErrMachineNotFound):
		status, result = http.StatusNotFound, apiError{Code: "machine-not-found", Message: err.Error()}
	}
	writeJSON(w, status, result)
}
