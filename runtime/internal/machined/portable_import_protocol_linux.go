package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerPortableImportRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/portable-imports", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PortableImports(q.Context(), actor)
		if err != nil {
			writePortableImportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/portable-imports", func(w http.ResponseWriter, q *http.Request) {
		var body PortableImportRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, maxMessageSize))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writePortableImportError(w, ErrStorageRequest)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ReservePortableImport(q.Context(), body.RequestID, body.Archive, actor)
		if err != nil {
			writePortableImportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("PUT /v1/portable-imports/{id}/archive", func(w http.ResponseWriter, q *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			writePortableImportError(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.portableImport(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writePortableImportError(w, err)
			return
		}
		if q.ContentLength != item.Archive.ArchiveBytes || q.Header.Get("Content-Type") != "application/octet-stream" || q.Header.Get("Content-Encoding") != "" {
			writePortableImportError(w, ErrStorageRequest)
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), rootRestoreTimeout(item.Archive.ArchiveBytes))
		defer cancel()
		deadline, _ := ctx.Deadline()
		if err := errors.Join(controller.SetReadDeadline(deadline), controller.SetWriteDeadline(deadline)); err != nil {
			writePortableImportError(w, err)
			return
		}
		interrupted := make(chan struct{})
		stopWatch := context.AfterFunc(ctx, func() { _ = controller.SetReadDeadline(time.Now()); close(interrupted) })
		defer func() {
			if !stopWatch() {
				<-interrupted
			}
		}()
		body := http.MaxBytesReader(w, q.Body, item.Archive.ArchiveBytes)
		defer func() { _ = body.Close() }()
		item, err = r.ReceivePortableImport(ctx, item.ID, body, actor)
		if err != nil {
			writePortableImportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func writePortableImportError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, ErrStorageRequest) {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, apiError{Code: "portable-import-incomplete", Message: ErrPortableImport.Error()})
}
