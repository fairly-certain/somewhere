// Package httpui contains shared HTTP safety, not application features.
package httpui

import (
	"encoding/json"
	"net/http"
	"net/url"
)

func JSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func Error(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
func Action(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Sw-Action") != "1" {
		http.Error(w, "missing action header", http.StatusForbidden)
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host != r.Host {
			http.Error(w, "cross-origin action refused", http.StatusForbidden)
			return false
		}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
		http.Error(w, "cross-site action refused", http.StatusForbidden)
		return false
	}
	return true
}
