package gates

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// FakeNode is one node of the fake tailnet a Pair runs on: its stable ID, its MagicDNS
// name, its owner's login, and the loopback port its daemon's listener serves on.
type FakeNode struct {
	ID, Name, Login string
	Port            int
}

// address is where the node's listener serves, as a connection's far end names it.
func (n FakeNode) address() string { return "127.0.0.1:" + strconv.Itoa(n.Port) }

// The fake tailnet's MagicDNS suffix.
const fakeSuffix = "fake.ts.net"

// FakeTailnet is a tailnet of fake nodes on loopback with one certificate authority, which
// signs each node's MagicDNS certificate.
type FakeTailnet struct {
	Nodes []FakeNode
	// Roots is the authority's certificate as PEM, a file the harness's --peer-roots names.
	Roots string
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	caPEM []byte
}

// LocalAPI is one daemon's fake host tailscaled: it answers the LocalAPI's status, whois
// and certificate pair as the exchanges recorded from both hosts' tailscaled under
// daemon/federation/testdata/localapi do, for its own node on the fake tailnet. It lives
// in the test process, so a test may change who it says is at the far end of a connection
// it does not know.
type LocalAPI struct {
	Socket  string
	tailnet *FakeTailnet
	self    FakeNode

	mu  sync.Mutex
	far *FakeNode
	// learned names the node behind a connection from an address no node listens on, as a
	// fleet's forwarders tell it (fleet.go).
	learned map[string]FakeNode
}

// Learn says node is at the far end of a connection from address.
func (a *LocalAPI) Learn(address string, node FakeNode) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.learned == nil {
		a.learned = map[string]FakeNode{}
	}
	a.learned[address] = node
}

// localapiFixture is a response body recorded from a host's tailscaled.
func localapiFixture(tb testing.TB, name string) map[string]any {
	tb.Helper()
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "daemon", "federation", "testdata", "localapi", name)
	data, err := os.ReadFile(path) // #nosec G304 -- the repository's own fixture.
	if err != nil {
		tb.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		tb.Fatal(err)
	}
	return out
}

// NewFakeTailnet is a tailnet of nodes named forge-<name>.fake.ts.net, each on a free
// loopback port, with its authority's certificate written under dir.
func NewFakeTailnet(tb testing.TB, dir string, names ...string) *FakeTailnet {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake tailnet CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	t := &FakeTailnet{ca: ca, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	t.Roots = filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(t.Roots, t.caPEM, 0o600); err != nil { //nolint:forbidigo // ok(files): writes the fake tailnet's roots in the test home
		tb.Fatal(err)
	}
	// Each port is distinct: a port freePort answers is free again at once, so a later call
	// can answer it too, which a fleet of a hundred nodes meets.
	taken := map[int]bool{}
	for i, name := range names {
		port := freePort(tb)
		for taken[port] {
			port = freePort(tb)
		}
		taken[port] = true
		t.Nodes = append(t.Nodes, FakeNode{
			ID: fmt.Sprintf("nFake%d%sCNTRL", i+1, strings.ToUpper(name[:1])), Name: "forge-" + name + "." + fakeSuffix,
			Login: "person@example.com", Port: port,
		})
	}
	return t
}

// freePort is a loopback port nothing listens on now.
func freePort(tb testing.TB) int {
	tb.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// pair is node's certificate pair, as the LocalAPI answers it: the private key, then the
// chain.
func (t *FakeTailnet) pair(node FakeNode) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: node.Name},
		DNSNames: []string{node.Name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, t.ca, &key.PublicKey, t.caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	return append(out, t.caPEM...), nil
}

// Client is an HTTPS client of the fake tailnet: it reaches every node's name on loopback
// and trusts the tailnet's authority.
func (t *FakeTailnet) Client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(t.ca)
	ports := map[string]string{}
	for _, n := range t.Nodes {
		ports[n.Name+":"+strconv.Itoa(n.Port)] = n.address()
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if mapped, ok := ports[address]; ok {
				address = mapped
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}}
}

// ServeLocalAPI serves node's fake LocalAPI on a Unix socket until the test ends. A
// connection from an address no node listens on is the far node's, the other node of a
// pair until SetFar names another.
func (t *FakeTailnet) ServeLocalAPI(tb testing.TB, node FakeNode) *LocalAPI {
	tb.Helper()
	dir := ShortDir(tb, "fl")
	api := &LocalAPI{Socket: filepath.Join(dir, "tailscaled.sock"), tailnet: t, self: node}
	for _, n := range t.Nodes {
		if n.ID != node.ID {
			far := n
			api.far = &far
			break
		}
	}
	status, whois := localapiFixture(tb, "linux-status.json"), localapiFixture(tb, "linux-whois.json")
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", api.Socket)
	if err != nil {
		tb.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.serve(w, r, status, whois)
	})}
	go func() { _ = server.Serve(listener) }()
	tb.Cleanup(func() { _ = server.Close() })
	return api
}

// SetFar says who is at the far end of a connection from an address no node listens on;
// nil says nobody is.
func (a *LocalAPI) SetFar(node *FakeNode) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.far = node
}

func (a *LocalAPI) whoIs(address string) *FakeNode {
	for _, n := range a.tailnet.Nodes {
		if n.address() == address {
			return &n
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.learned[address]; ok {
		return &n
	}
	return a.far
}

// nodeStatus is node in the shape of the recorded status's Self member.
func nodeStatus(recorded map[string]any, node FakeNode) map[string]any {
	out := map[string]any{}
	for k, v := range recorded {
		out[k] = v
	}
	out["ID"], out["DNSName"], out["HostName"] = node.ID, node.Name+".", strings.Split(node.Name, ".")[0]
	out["TailscaleIPs"], out["Online"] = []string{"127.0.0.1"}, true
	return out
}

func (a *LocalAPI) serve(w http.ResponseWriter, r *http.Request, status, whois map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/localapi/v0/status":
		out := map[string]any{}
		for k, v := range status {
			out[k] = v
		}
		recordedSelf, _ := status["Self"].(map[string]any)
		out["Self"] = nodeStatus(recordedSelf, a.self)
		out["TailscaleIPs"], out["CertDomains"], out["MagicDNSSuffix"] = []string{"127.0.0.1"}, []string{a.self.Name}, fakeSuffix
		users := map[string]any{}
		peers := map[string]any{}
		for i, n := range a.tailnet.Nodes {
			uid := strconv.Itoa(1000 + i)
			users[uid] = map[string]any{"ID": 1000 + i, "LoginName": n.Login, "DisplayName": "A Person"}
			if n.ID == a.self.ID {
				out["Self"].(map[string]any)["UserID"] = 1000 + i
				continue
			}
			peer := nodeStatus(recordedSelf, n)
			peer["UserID"] = 1000 + i
			peers[fmt.Sprintf("nodekey:%064d", i)] = peer
		}
		out["User"] = users
		out["Peer"] = nil
		if r.URL.Query().Get("peers") != "false" {
			out["Peer"] = peers
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.URL.Path == "/localapi/v0/whois":
		addr := r.URL.Query().Get("addr")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			http.Error(w, "invalid 'addr' parameter", http.StatusBadRequest)
			return
		}
		node := a.whoIs(addr)
		if node == nil {
			http.Error(w, "no match for IP:port", http.StatusNotFound)
			return
		}
		out := map[string]any{}
		for k, v := range whois {
			out[k] = v
		}
		recordedNode, _ := whois["Node"].(map[string]any)
		n := map[string]any{}
		for k, v := range recordedNode {
			n[k] = v
		}
		n["StableID"], n["Name"], n["ComputedName"] = node.ID, node.Name+".", strings.Split(node.Name, ".")[0]
		out["Node"] = n
		out["UserProfile"] = map[string]any{"ID": 1, "LoginName": node.Login, "DisplayName": "A Person", "ProfilePicURL": ""}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(r.URL.Path, "/localapi/v0/cert/") && r.URL.Query().Get("type") == "pair":
		if strings.TrimPrefix(r.URL.Path, "/localapi/v0/cert/") != a.self.Name {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		pair, err := a.tailnet.pair(a.self)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(pair)
	default:
		http.NotFound(w, r)
	}
}

// Pair is two harness daemons on one fake tailnet, A on forge-a.fake.ts.net and B on
// forge-b.fake.ts.net, each with its own fake LocalAPI, listening on loopback at its node's
// port with a certificate the tailnet's authority signed, and trusting that authority.
type Pair struct {
	Tailnet *FakeTailnet
	A, B    *Harness
	// APIA and APIB are A's and B's fake LocalAPIs.
	APIA, APIB *LocalAPI
}

// pairApprovals lets the person enrol and revoke daemons, and wake and sleep machines,
// without being asked, as a person answering y would, so a gate drives forge daemon enroll,
// revoke and forge fleet wake to settlement.
const pairApprovals = `- {principal: "*@*", action: "kernel.daemon.enroll.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.daemon.revoke.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
`

// StartPair starts both daemons with --tailnet and waits until each serves its peer routes.
func StartPair(tb testing.TB) *Pair {
	tb.Helper()
	return StartPairWith(tb, "", "")
}

// StartPairWith is StartPair with more of forge.yaml for A and for B, such as a fake
// instance's machines under instances.
func StartPairWith(tb testing.TB, configA, configB string) *Pair {
	tb.Helper()
	return StartPairSides(tb, PairSide{Config: configA}, PairSide{Config: configB})
}

// PairSide is what one daemon of a Pair starts with beside the pair's own: more of
// forge.yaml, its saved approvals in place of the pair's, and files and executables under
// its home.
type PairSide struct {
	Config      string
	Approvals   *string
	Files       map[string]string
	Executables map[string]string
}

// StartPairSides is StartPair with each side's own configuration, approvals and files.
func StartPairSides(tb testing.TB, a, b PairSide) *Pair {
	tb.Helper()
	dir := ShortDir(tb, "fp")
	tailnet := NewFakeTailnet(tb, dir, "a", "b")
	p := &Pair{Tailnet: tailnet}
	start := func(node FakeNode, side PairSide) (*Harness, *LocalAPI) {
		api := tailnet.ServeLocalAPI(tb, node)
		approvals := pairApprovals
		if side.Approvals != nil {
			approvals = *side.Approvals
		}
		h := Start(tb, Options{
			Config:      fmt.Sprintf("fleet:\n  local_name: %s\n  port: %d\n", strings.Split(node.Name, ".")[0], node.Port) + side.Config,
			Approvals:   &approvals,
			Files:       side.Files,
			Executables: side.Executables,
			Args:        []string{"--tailnet", "--localapi", api.Socket, "--peer-roots", tailnet.Roots},
		})
		return h, api
	}
	p.A, p.APIA = start(tailnet.Nodes[0], a)
	p.B, p.APIB = start(tailnet.Nodes[1], b)
	client := tailnet.Client()
	for _, n := range tailnet.Nodes {
		deadline := time.Now().Add(15 * time.Second)
		for {
			status, _, err := p.Hello(client, n, "")
			if err == nil && status == http.StatusOK {
				break
			}
			if time.Now().After(deadline) {
				tb.Fatalf("%s did not serve its peer routes within 15 s: %d %v", n.Name, status, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return p
}

// Hello is GET /v1/peers/hello at node's listener over the fake tailnet, claiming the
// daemon ID claim when it is not empty.
func (p *Pair) Hello(client *http.Client, node FakeNode, claim string) (int, []byte, error) {
	return p.Peer(client, node, "/v1/peers/hello", claim)
}

// Peer is GET of a peer route, path with its query, at node's listener over the fake
// tailnet, claiming the daemon ID claim when it is not empty.
func (p *Pair) Peer(client *http.Client, node FakeNode, path, claim string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+node.Name+":"+strconv.Itoa(node.Port)+path, http.NoBody)
	if err != nil {
		return 0, nil, err
	}
	if claim != "" {
		request.Header.Set("Sw-Daemon", claim)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err == nil && !json.Valid(bytes.TrimSpace(body)) && response.Header.Get("Content-Type") == "application/json" {
		err = fmt.Errorf("the answer is not JSON: %s", body)
	}
	return response.StatusCode, body, err
}

// RunStopped runs the harness binary once over h's home, socket, store and configuration
// with h's own flags and extra, while the daemon is stopped, and answers what it printed.
func (h *Harness) RunStopped(extra ...string) (stdout []byte, stderr string, err error) {
	args := []string{"--socket", h.Socket, "--store", h.Store, "--config", h.Config}
	args = append(args, h.options.Args...)
	args = append(args, extra...)
	//nolint:forbidigo // debt(process): runs a stopped daemon command outside a process group
	cmd := exec.CommandContext(context.Background(), h.binary, args...) // #nosec G204 -- the harness binary the gate target built.
	cmd.Env = append(os.Environ(), "HOME="+h.Home)
	var errs bytes.Buffer
	cmd.Stderr = &errs
	stdout, err = cmd.Output()
	return stdout, errs.String(), err
}
