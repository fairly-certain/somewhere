package machined

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
)

func registerArtifactRoutes(mux *http.ServeMux, registry *Registry) {
	mux.HandleFunc("GET /v1/runtime/vmm", func(w http.ResponseWriter, request *http.Request) {
		status, err := registry.VMMStatus(request.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "vmm-read-failed", Message: "cannot inspect the approved VMM release"})
			return
		}
		writeJSON(w, http.StatusOK, status)
	})
	mux.HandleFunc("GET /v1/artifacts", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.Artifacts(request.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "artifact-read-failed", Message: "cannot read artifact records"})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/artifacts/imports", func(w http.ResponseWriter, request *http.Request) {
		items, err := registry.ArtifactImports(request.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "import-read-failed", Message: "cannot read artifact import history"})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/artifacts/{kind}/{digest}", func(w http.ResponseWriter, request *http.Request) {
		kind := runtimeimage.Kind(request.PathValue("kind"))
		limit := int64(2 << 30)
		if kind == runtimeimage.ImageKind {
			limit = 10 << 30
		}
		if _, err := kind.ManifestName(); err != nil || !artifactDigestPattern.MatchString(request.PathValue("digest")) || request.ContentLength <= 0 || request.ContentLength > limit ||
			request.Header.Get("Content-Type") != "application/x-tar" || request.Header.Get("Content-Encoding") != "" {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-artifact-upload", Message: "expected a bounded regular-file archive and an approved manifest digest"})
			return
		}
		if kind == runtimeimage.VMMKind {
			if _, err := runtimevmm.ApprovedManifest(request.PathValue("digest")); err != nil {
				writeJSON(w, http.StatusBadRequest, apiError{Code: "vmm-release-not-approved", Message: "installed service does not approve this host executable manifest; use a compatible management service"})
				return
			}
		}
		ctx, cancel := context.WithTimeout(request.Context(), artifactImportTimeout)
		defer cancel()
		controller := http.NewResponseController(w)
		deadline, _ := ctx.Deadline()
		if err := errors.Join(controller.SetReadDeadline(deadline), controller.SetWriteDeadline(deadline)); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "upload-deadline-failed", Message: "cannot bound artifact transfer"})
			return
		}
		interrupted := make(chan struct{})
		stopWatch := context.AfterFunc(ctx, func() {
			_ = controller.SetReadDeadline(time.Now())
			close(interrupted)
		})
		defer func() {
			if !stopWatch() {
				<-interrupted
			}
		}()
		body := http.MaxBytesReader(w, request.Body, limit)
		defer func() { _ = body.Close() }()
		actor, _ := request.Context().Value(peerKey{}).(uint32)
		receipt, err := registry.receiveArtifactArchive(ctx, kind, request.PathValue("digest"), body, request.ContentLength, actor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Code: "artifact-import-failed", Message: "artifact import was not committed; verify the source bundle and inspect import history"})
			return
		}
		writeJSON(w, http.StatusOK, receipt)
	})
}
