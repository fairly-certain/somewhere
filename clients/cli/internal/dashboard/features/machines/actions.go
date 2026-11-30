package machines

import (
	"context"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/httpui"
)

func (h Handler) component(w http.ResponseWriter, r *http.Request) {
	if !httpui.Action(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := h.source.Component(ctx, r.PathValue("host"), r.PathValue("machine"), r.PathValue("action"), r.PathValue("component")); err != nil {
		httpui.Error(w, http.StatusBadRequest, err)
		return
	}
	httpui.JSON(w, map[string]string{"status": "completed"})
}
func (h Handler) connection(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := h.source.Connect(ctx, r.PathValue("host"), r.PathValue("machine"), "status", nil)
	if err != nil {
		httpui.Error(w, http.StatusBadRequest, err)
		return
	}
	httpui.JSON(w, result)
}
func (h Handler) connect(w http.ResponseWriter, r *http.Request) {
	if !httpui.Action(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	result, err := h.source.Connect(ctx, r.PathValue("host"), r.PathValue("machine"), r.PathValue("action"), nil)
	if err != nil {
		httpui.Error(w, http.StatusBadRequest, err)
		return
	}
	httpui.JSON(w, result)
}
func (h Handler) wake(w http.ResponseWriter, r *http.Request) {
	if !httpui.Action(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := h.source.Wake(ctx, r.PathValue("host"), r.PathValue("machine"))
	if err != nil {
		httpui.Error(w, http.StatusBadRequest, err)
		return
	}
	httpui.JSON(w, result)
}
