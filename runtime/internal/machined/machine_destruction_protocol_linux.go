package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerMachineDestructionRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("POST /v1/machines/{id}/destroy", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(machineDestructionTimeout)); err != nil {
			writeDestructionReservationError(w)
			return
		}
		var body MachineDestructionRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeDestructionReservationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.DestroyMachine(q.Context(), q.PathValue("id"), body.RequestID, actor, body.Force)
		if err != nil {
			writeDestructionRefusal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
