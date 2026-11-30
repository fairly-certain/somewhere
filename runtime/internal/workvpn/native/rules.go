package native

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// ruleBook holds the native gateway's hostname rules. It saves each change to the
// settings file before the gateway uses it, so a restart keeps it.
type ruleBook struct {
	mu   sync.Mutex
	path string
	// endpoint is the work VPN server's name, kept direct whenever a rule covers it, as
	// on the cloud gateway. Empty when the profile beside the settings cannot be read.
	endpoint string
	settings Settings
	current  atomic.Pointer[workvpn.Config]
	// address is the node's tailnet address once it answers, where clients send DNS.
	address atomic.Pointer[netip.Addr]
}

func newRuleBook(path string, s Settings) *ruleBook {
	b := &ruleBook{path: path, settings: s}
	if path != "" {
		b.endpoint, _ = workvpn.ProfileRemoteHost(filepath.Join(filepath.Dir(path), "client.conf"))
	}
	b.current.Store(&s.Gateway)
	return b
}

// Config returns the current rules, with the rest of the gateway's configuration.
func (b *ruleBook) Config() workvpn.Config { return *b.current.Load() }

func (b *ruleBook) view() workvpn.Rules {
	rules := b.Config().Rules()
	if address := b.address.Load(); address != nil {
		rules.DNSAddress = address.String()
	}
	return rules
}

// change applies one edit, saves it and then makes it current.
func (b *ruleBook) change(edit func(workvpn.Config) (workvpn.Config, error)) error {
	if b.path == "" {
		return errors.New("this gateway was started without a settings file, so its rules cannot change")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	updated, err := edit(b.Config())
	if err != nil {
		return err
	}
	if b.endpoint != "" {
		updated, _ = workvpn.ProtectEndpoint(updated, b.endpoint)
	}
	s := b.settings
	s.Gateway = updated
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(b.path, append(data, '\n'), 0o600, 0o700); err != nil {
		return err
	}
	b.settings = s
	b.current.Store(&updated)
	return nil
}

// ServeHTTP answers GET /v1/rules, POST /v1/rules {"args": [ACTION, NAME]} and
// POST /v1/rules/replace with the desired rules, each with the resulting rules.
func (b *ruleBook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	var err error
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/rules":
	case r.Method == http.MethodPost && r.URL.Path == "/v1/rules":
		var request struct {
			Args []string `json:"args"`
		}
		if err := decodeStrict(body, &request); err != nil || len(request.Args) != 2 {
			http.Error(w, "send args: [add|remove|exclude|unexclude, NAME]", http.StatusBadRequest)
			return
		}
		err = b.change(func(c workvpn.Config) (workvpn.Config, error) {
			return workvpn.EditRules(c, request.Args[0], request.Args[1])
		})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/rules/replace":
		var desired workvpn.DesiredRules
		if err := decodeStrict(body, &desired); err != nil {
			http.Error(w, "invalid desired rules", http.StatusBadRequest)
			return
		}
		err = b.change(func(c workvpn.Config) (workvpn.Config, error) { return workvpn.ReplaceRules(c, desired) })
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b.view())
}

func decodeStrict(r io.Reader, out any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	return decoder.Decode(out)
}
