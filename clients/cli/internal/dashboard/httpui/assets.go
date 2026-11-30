package httpui

import (
	"embed"
	"net/http"
)

//go:embed assets/app.css
var styles embed.FS

func RegisterStatic(mux *http.ServeMux) {
	mux.HandleFunc("GET /static/app.css", func(w http.ResponseWriter, _ *http.Request) {
		data, err := styles.ReadFile("assets/app.css")
		if err != nil {
			http.Error(w, "style unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/css")
		_, _ = w.Write(data)
	})
}
