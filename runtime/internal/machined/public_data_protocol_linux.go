package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func writePublicDataError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "public-data-conflict", Message: ErrPublicData.Error()})
}

func registerPublicDataRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/public-base-data", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PublicData(q.Context(), actor)
		if err != nil {
			writePublicDataError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/public-base-data", func(w http.ResponseWriter, q *http.Request) {
		var body PublicDataRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 2*basework.MaxMetadataBytes))
		d.DisallowUnknownFields()
		if publicBuildDeadline(w) != nil || d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writePublicDataError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ReservePublicData(q.Context(), body, actor)
		if err != nil {
			// The cause says whether a retry can succeed, for example when the
			// plan pins a companion other than the runtime's.
			writeJSON(w, http.StatusConflict, stepRefusalError("public-data-conflict", ErrPublicData.Error(), err, ErrPublicData, basework.ErrWork))
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	capacity := make(chan struct{}, 8)
	mux.HandleFunc("POST /v1/public-base-data/{id}/run", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.publicData(q.Context(), q.PathValue("id"))
		if err != nil || item.ActorUID != actor || q.Header.Get("Content-Type") != publicDataStreamType || q.Header.Get("Content-Encoding") != "" {
			writePublicDataError(w)
			return
		}
		select {
		case capacity <- struct{}{}:
			defer func() { <-capacity }()
		default:
			writePublicDataError(w)
			return
		}
		controller := http.NewResponseController(w)
		if controller.EnableFullDuplex() != nil || publicBuildDeadline(w) != nil {
			writePublicDataError(w)
			return
		}
		w.Header().Set("Content-Type", publicDataStreamType)
		w.Header().Set(protocolHeader, strconv.Itoa(ProtocolVersion))
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
		if controller.Flush() != nil {
			return
		}
		stream := &serverGuestStream{reader: q.Body, writer: w, controller: controller}
		ctx, cancel := context.WithTimeout(q.Context(), publicBuildTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
		defer stop()
		message := func(kind, boot, phase string, payload json.RawMessage) error {
			return basework.WriteDataMessage(stream, basework.DataMessage{Kind: kind, DataID: item.ID, InputsSHA256: item.Inputs.SHA256, GuestBootID: boot, Phase: phase, Payload: payload})
		}
		err = r.runPublicData(ctx, item.ID, actor, stream, func(boot string) (string, error) {
			if err := message("ready", boot, "", nil); err != nil {
				return "", err
			}
			return basework.ReadDataCredential(stream)
		}, func(boot, phase string) error { return message("phase", boot, phase, nil) }, func(done PublicData) error {
			raw, err := json.Marshal(done)
			if err != nil {
				return err
			}
			return message("complete", done.Result.GuestBootID, "", raw)
		})
		if err != nil {
			_ = controller.SetWriteDeadline(time.Now().Add(time.Second))
			_ = message("failure", "", "", nil)
		}
	})
}
