package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

func registerPortableExportRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machines/{id}/persistent-storage", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.PersistentStorage(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /v1/checkpoints/{id}/portable-export-review", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.ReviewCheckpointExport(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /v1/portable-exports", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.PortableExports(q.Context())
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/portable-exports/{id}", func(w http.ResponseWriter, q *http.Request) {
		item, err := r.portableExport(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/checkpoints/{id}/portable-exports", func(w http.ResponseWriter, q *http.Request) {
		var body PortableExportRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || !importIDPattern.MatchString(body.RequestID) {
			writeStorageError(w, ErrStorageRequest)
			return
		}
		source, err := r.rootCheckpoint(q.Context(), q.PathValue("id"))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(rootRestoreTimeout(2*source.Root.CapacityBytes + 128<<30))); err != nil {
			writePortableExportError(w, err)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ExportCheckpoint(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /v1/portable-exports/{id}/archive", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.portableExport(q.Context(), q.PathValue("id"))
		if err != nil || item.ActorUID != actor || item.Stage != "ready" && item.Stage != "cleanup" {
			writePortableExportError(w, errors.Join(ErrPortableExport, err))
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), rootRestoreTimeout(item.Archive.ArchiveBytes))
		defer cancel()
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(rootRestoreTimeout(item.Archive.ArchiveBytes))); err != nil {
			writePortableExportError(w, err)
			return
		}
		// Download deliberately does not inspect the source pool or re-open source
		// disks. Only the retained independent archive and its fixed receipt matter.
		if _, err := r.verifyPortableExport(ctx, item); err != nil {
			writePortableExportError(w, err)
			return
		}
		root, err := os.OpenRoot(filepath.Join(r.directory, "exports", item.ID))
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		defer func() { _ = root.Close() }()
		f, err := exportFile(root, "backup.forge", os.O_RDONLY, false)
		if err != nil {
			writePortableExportError(w, err)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(item.Archive.ArchiveBytes, 10))
		w.Header().Set("ETag", `"`+item.Archive.ArchiveSHA256+`"`)
		w.Header().Set(protocolHeader, strconv.Itoa(ProtocolVersion))
		buffer := make([]byte, runtimebackup.ChunkBytes)
		for {
			if ctx.Err() != nil {
				return
			}
			n, readErr := f.Read(buffer)
			if n > 0 {
				if written, err := w.Write(buffer[:n]); err != nil || written != n {
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	})
}

func writePortableExportError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, ErrStorageRequest) {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, apiError{Code: "portable-export-incomplete", Message: "portable export refused or incomplete; retain source and staging, inspect the export record and retry the same request"})
}
