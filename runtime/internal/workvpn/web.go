package workvpn

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// WebAddress is the loopback listener that Tailscale Serve publishes inside the tailnet.
const WebAddress = "127.0.0.1:8471"

const (
	deviceCookie = "forge_vpn_device"
	// requestHeader is required on every POST. Browsers cannot add it cross-site
	// without a CORS preflight, which this server never approves.
	requestHeader = "X-Sw-VPN"
	// loginHeader is set by Tailscale Serve for requests from user-owned devices.
	loginHeader = "Tailscale-User-Login"
)

//go:embed web
var webFiles embed.FS

// WebServer is the tailnet controller page. It calls the same control contract as the CLI.
type WebServer struct {
	Store   WebStore
	Control Control
	Health  func(context.Context) Health
	// Infrastructure describes the machine the gateway runs on.
	Infrastructure func(context.Context) contract.Infrastructure
	Now            func() time.Time
}

// Handler serves the page, pairing and the authenticated API.
func (w WebServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", w.page("web/index.html"))
	mux.HandleFunc("GET /pair", w.page("web/index.html"))
	mux.HandleFunc("GET /app.js", w.page("web/app.js"))
	mux.HandleFunc("GET /app.css", w.page("web/app.css"))
	mux.HandleFunc("POST /api/pair", w.pair)
	// The app contract's operations, for paired devices only.
	contract.HandlerWithOptions(contract.NewStrictHandlerWithOptions(contractAPI{w}, nil, contract.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			writeContractError(rw, http.StatusBadRequest, "invalid request")
		},
		ResponseErrorHandlerFunc: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			writeContractError(rw, http.StatusInternalServerError, "response failed")
		},
	}), contract.StdHTTPServerOptions{BaseRouter: mux, Middlewares: []contract.MiddlewareFunc{w.paired}})
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		h := rw.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Method == http.MethodPost && r.Header.Get(requestHeader) != "1" {
			http.Error(rw, "missing request header", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(rw, r)
	})
}

func (w WebServer) page(name string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		data, err := webFiles.ReadFile(name)
		if err != nil {
			http.NotFound(rw, nil)
			return
		}
		switch {
		case strings.HasSuffix(name, ".js"):
			rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case strings.HasSuffix(name, ".css"):
			rw.Header().Set("Content-Type", "text/css; charset=utf-8")
		default:
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		_, _ = rw.Write(data)
	}
}

type apiError struct {
	Error string `json:"error"`
}

func writeJSON(rw http.ResponseWriter, status int, value any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(value)
}

func decode(r *http.Request, value any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func (w WebServer) pair(rw http.ResponseWriter, r *http.Request) {
	login := r.Header.Get(loginHeader)
	if login == "" {
		writeJSON(rw, http.StatusForbidden, apiError{"open this page from your own device through Tailscale"})
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if decode(r, &body) != nil {
		writeJSON(rw, http.StatusBadRequest, apiError{"invalid request"})
		return
	}
	token, device, err := w.Store.CompletePairing(body.Code, login, w.Now())
	if err != nil {
		writeJSON(rw, http.StatusForbidden, apiError{err.Error()})
		return
	}
	http.SetCookie(rw, &http.Cookie{Name: deviceCookie, Value: token, Path: "/", MaxAge: 365 * 24 * 3600, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	writeJSON(rw, http.StatusOK, map[string]string{"device": device.Name})
}

// paired admits only a paired device, from the Tailscale login that paired it.
func (w WebServer) paired(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(deviceCookie)
		if err != nil {
			writeContractError(rw, http.StatusUnauthorized, "pair this device first")
			return
		}
		if _, ok := w.Store.Authenticate(cookie.Value, r.Header.Get(loginHeader), w.Now()); !ok {
			writeContractError(rw, http.StatusUnauthorized, "this device is not paired or was revoked")
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, 4096)
		next.ServeHTTP(rw, r)
	})
}

// Notifier posts generic alerts when the VPN needs a person, and when it recovers.
type Notifier struct {
	Store    WebStore
	Control  Control
	Send     func(ctx context.Context, topic, message string) error
	Interval time.Duration
}

// Run polls the local service until ctx ends. It sends one message per change.
func (n Notifier) Run(ctx context.Context) {
	last, alerted := "", false
	for {
		response, err := n.Control(ctx, Request{Protocol: Protocol, Action: "status"})
		if err == nil && response.Error == "" {
			state := response.Status.State
			if state != last {
				// Recovery follows any earlier alert, even through connecting or authenticating.
				message := AlertFor(state, response.Status.Desired)
				switch {
				case message != "":
					alerted = true
				case state == "connected" && alerted:
					message, alerted = "The work VPN is connected again.", false
				}
				if message != "" {
					if web, err := n.Store.Read(); err == nil && web.NtfyTopic != "" {
						_ = n.Send(ctx, web.NtfyTopic, message)
					}
				}
				last = state
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(n.Interval):
		}
	}
}

// SendNtfy posts one message to ntfy.sh. Messages carry no hostnames, codes or usernames.
func SendNtfy(ctx context.Context, topic, message string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://ntfy.sh/"+topic, strings.NewReader(message))
	if err != nil {
		return err
	}
	request.Header.Set("Title", "Forge work VPN")
	request.Header.Set("Tags", "key")
	if strings.Contains(message, "fresh code") || strings.Contains(message, "rejected") {
		request.Header.Set("Priority", "high")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("ntfy rejected the alert")
	}
	return nil
}

// ServeWeb runs the controller page and the notifier until ctx ends.
func ServeWeb(ctx context.Context, c Config, health func(context.Context) Health) error {
	if err := c.Validate(); err != nil {
		return err
	}
	store := WebStore{Path: WebStateFile}
	go Notifier{Store: store, Control: Call, Send: SendNtfy, Interval: 30 * time.Second}.Run(ctx)
	server := &http.Server{Handler: WebServer{Store: store, Control: Call, Health: health, Infrastructure: GCEInfrastructure(&http.Client{}), Now: time.Now}.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", WebAddress)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
