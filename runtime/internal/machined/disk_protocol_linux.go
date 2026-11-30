package machined

import (
	"errors"
	"net/http"
	"time"
)

func registerDiskRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/disks", func(w http.ResponseWriter, request *http.Request) {
		inventory, err := registry.DiskInventory(request.Context())
		if err != nil {
			writeStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, inventory)
	})
	mux.HandleFunc("POST /v1/machines/{id}/root-disk", func(w http.ResponseWriter, request *http.Request) {
		if !importIDPattern.MatchString(request.PathValue("id")) {
			writeMachineError(w, ErrMachineNotFound)
			return
		}
		// Preparation takes no payload, path, device or executable from the peer.
		if request.ContentLength != 0 || request.Header.Get("Transfer-Encoding") != "" || len(request.TransferEncoding) != 0 {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		controller := http.NewResponseController(w)
		if err := controller.SetWriteDeadline(time.Now().Add(diskPrepareTimeout)); err != nil {
			writeStorageError(w, err)
			return
		}
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		disk, err := registry.PrepareRootDisk(request.Context(), request.PathValue("id"), actor)
		if err != nil {
			if errors.Is(err, ErrMachineNotFound) {
				writeMachineError(w, err)
			} else {
				writeStorageError(w, err)
			}
			return
		}
		writeJSON(w, http.StatusOK, disk)
	})
}
