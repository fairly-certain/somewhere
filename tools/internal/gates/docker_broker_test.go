package gates_test

// Brokered access on the live engine (checkpoints-grants-pools.md, "Phase D2: brokered
// access"): a forged-harness with one Docker instance and access.yaml, a local HTTPS server
// that stands in for GitLab, Basic API, ProGet and a model provider behind a test authority, and a
// machine image with git and sw-guestd. The rows are the design's gate:
//
//   - a machine clones from GitLab and calls the model provider, Basic API and ProGet through
//     127.0.0.1:7700 with no token in its filesystem or environment;
//   - a request that carries its own credential is refused and never reaches the service;
//   - revoking the grant fails the next request, measured over at least 100 revocations;
//   - the time the broker adds to a request, against a direct call to the same server;
//   - a fork's copy cannot reach the source's socket and holds no grant, and the machine made
//     again from its capture under its name holds none of the grant of the one before it;
//   - a reusable base, the source's capture, holds no credential;
//   - an agent run's grant outside its ceiling is denied without an ask.
//
// It runs only with SOMEWHERE_DOCKER_LIVE=1, from make live-docker-broker, under the live
// Docker gates' lock, and touches only containers, images and volumes labelled with its own
// instance, and the guest image it builds, labelled dev.fairlycertain.somewhere.test=d2-guest.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cgi"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

const (
	brokerInstance   = "forge-docker-test-broker"
	brokerPrefix     = "forge-docker-test-broker-"
	brokerLabel      = "dev.fairlycertain.somewhere.instance=" + brokerInstance
	brokerGuestImage = "forge-docker-test-broker-guest:d2"
	brokerGuestLabel = "dev.fairlycertain.somewhere.test=d2-guest"
	brokerSocket     = "/run/sw/broker.sock"
	basicAPIUser     = "gate@example.com"
	revocations      = 100
	overheadRequests = 200
)

// brokerTokens are the stand-in services' secrets for this run, which forged reads from its
// environment and no machine may ever hold.
type brokerTokens struct{ gitlab, basicAPI, proget, model string }

func (k brokerTokens) all() []string { return []string{k.gitlab, k.basicAPI, k.proget, k.model} }

func randomToken(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b)
}

// testAuthority is a certificate authority made for this run, and a server certificate it
// signed for 127.0.0.1: the broker trusts the authority through access.yaml's roots.
func testAuthority(t *testing.T) (caPEM []byte, server tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "forge-d2-gate-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}
}

// standIn is the local HTTPS server that stands in for the four services. It answers only a
// request with its service's credential, serves a Git repository over smart HTTP under
// /gitlab, and records every credential-like header it was sent.
type standIn struct {
	url     string
	ca      []byte
	mu      sync.Mutex
	headers []string
	served  map[string]int
}

func (s *standIn) saw(header string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.headers, func(h string) bool { return strings.Contains(h, header) })
}

func (s *standIn) count(service string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served[service]
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	command := exec.Command("git", args...) // #nosec G204 -- the gate's own repository.
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_AUTHOR_NAME=gate", "GIT_AUTHOR_EMAIL=gate@example.com", "GIT_COMMITTER_NAME=gate", "GIT_COMMITTER_EMAIL=gate@example.com")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func startStandIn(t *testing.T, tokens brokerTokens) *standIn {
	t.Helper()
	ca, cert := testAuthority(t)
	repos := t.TempDir()
	work := t.TempDir()
	gitRun(t, repos, "init", "--quiet", "--bare", "group/repo.git")
	gitRun(t, work, "init", "--quiet", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "README"), []byte("brokered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, work, "add", "README")
	gitRun(t, work, "commit", "--quiet", "-m", "the gate's repository")
	gitRun(t, work, "push", "--quiet", filepath.Join(repos, "group", "repo.git"), "main")
	gitRun(t, filepath.Join(repos, "group", "repo.git"), "symbolic-ref", "HEAD", "refs/heads/main")
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	s := &standIn{ca: ca, served: map[string]int{}}
	backend := &cgi.Handler{Path: gitPath, Args: []string{"http-backend"}, Root: "/gitlab",
		Env: []string{"GIT_PROJECT_ROOT=" + repos, "GIT_HTTP_EXPORT_ALL=1"}}
	basic := func(r *http.Request, user, token string) bool {
		u, p, ok := r.BasicAuth()
		return ok && u == user && p == token
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		for _, name := range []string{"Authorization", "Private-Token", "X-Apikey", "X-Api-Key"} {
			if v := r.Header.Get(name); v != "" {
				s.headers = append(s.headers, name+": "+v)
			}
		}
		service, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		s.served[service]++
		s.mu.Unlock()
		ok := false
		switch service {
		case "gitlab":
			ok = basic(r, "oauth2", tokens.gitlab)
		case "basic-api":
			ok = basic(r, basicAPIUser, tokens.basicAPI)
		case "proget":
			ok = r.Header.Get("X-ApiKey") == tokens.proget
		case "model":
			ok = r.Header.Get("x-api-key") == tokens.model && r.Method == http.MethodPost
		}
		if !ok {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		switch service {
		case "gitlab":
			if strings.Contains(r.URL.Path, ".git/") {
				backend.ServeHTTP(w, r)
				return
			}
			_, _ = io.WriteString(w, `{"username": "gate"}`)
		case "model":
			_, _ = io.WriteString(w, `{"content": [{"type": "text", "text": "brokered"}]}`)
		default:
			_, _ = io.WriteString(w, `{"service": "`+service+`"}`)
		}
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	s.url = "https://" + listener.Addr().String()
	return s
}

// dockerCLI runs the docker command, for what the engine's API makes long-winded: a build, an
// exec, an export and a save.
func dockerCLI(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- the gate's own containers and image.
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// guestImage builds the gate's machine image, Alpine with git and the static sw-guestd
// SOMEWHERE_GUESTD_STATIC names, and answers it pinned by digest as the Docker kind requires.
func guestImage(t *testing.T) string {
	t.Helper()
	guestd := gates.Binary(t, "SOMEWHERE_GUESTD_STATIC")
	dir := t.TempDir()
	data, err := os.ReadFile(guestd) // #nosec G304 -- the gate target's build.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sw-guestd"), data, 0o755); err != nil { // #nosec G306 -- copied into the image.
		t.Fatal(err)
	}
	dockerfile := "FROM alpine:3.20\nRUN apk add --no-cache git\nCOPY sw-guestd /usr/local/bin/sw-guestd\nLABEL " + brokerGuestLabel + "\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	dockerCLI(t, "build", "-q", "-t", brokerGuestImage, dir)
	var digests []string
	if err := json.Unmarshal(bytes.TrimSpace(dockerCLI(t, "image", "inspect", brokerGuestImage, "--format", "{{json .RepoDigests}}")), &digests); err != nil || len(digests) == 0 {
		t.Fatalf("the guest image has no digest: %v %v", digests, err)
	}
	return digests[0]
}

// sweepBroker removes every container, image and volume the gate's instance labelled.
func sweepBroker(t *testing.T, e engine) {
	t.Helper()
	filter := url.QueryEscape(`{"label":["` + brokerLabel + `"]}`)
	var containers []dockerContainer
	if err := e.do(http.MethodGet, "/containers/json?all=true&filters="+filter, &containers); err != nil {
		t.Fatal(err)
	}
	for _, c := range containers {
		_ = e.do(http.MethodDelete, "/containers/"+c.ID+"?force=true&v=true", nil)
	}
	var images []dockerImage
	if err := e.do(http.MethodGet, "/images/json?filters="+filter, &images); err != nil {
		t.Fatal(err)
	}
	for _, i := range images {
		_ = e.do(http.MethodDelete, "/images/"+i.ID+"?force=true", nil)
	}
	var volumes struct {
		Volumes []dockerVolume `json:"Volumes"`
	}
	if err := e.do(http.MethodGet, "/volumes?filters="+filter, &volumes); err != nil {
		t.Fatal(err)
	}
	for _, v := range volumes.Volumes {
		_ = e.do(http.MethodDelete, "/volumes/"+v.Name+"?force=true", nil)
	}
}

// guest runs a shell command in the machine's container and answers its output and whether
// it exited zero.
func guest(t *testing.T, machine, script string) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "exec", brokerPrefix+machine, "sh", "-c", script).CombinedOutput() // #nosec G204 -- the gate's own container.
	return string(out), err == nil
}

// forwarderListen is 127.0.0.1:7700 in /proc/net/tcp, where sw-guestd's forwarder listens.
const forwarderListen = "0100007F:1E14"

// awaitListening waits up to 30 s for read, a guest's /proc/net/tcp, to show local listening.
func awaitListening(t *testing.T, local string, read func() string) {
	t.Helper()
	if !wait.ForEvery(30*time.Second, 100*time.Millisecond, func() bool {
		return slices.ContainsFunc(strings.Split(read(), "\n"), func(l string) bool {
			f := strings.Fields(l)
			return len(f) > 3 && f[1] == local && f[3] == "0A"
		})
	}) {
		t.Fatalf("nothing in the guest listens on %s", local)
	}
}

// brokerMachineRow is the machines View's row of docker/<machine>, or none.
func brokerMachineRow(t *testing.T, h *gates.Harness, machine string) map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/machines", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the machines View: %d %v", status, err)
	}
	var view struct {
		Rows []struct {
			Current map[string]any `json:"current"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatal(err)
	}
	for _, row := range view.Rows {
		if row.Current["machine"] == "docker/"+machine {
			return row.Current
		}
	}
	return nil
}

// channelOf waits until the machine runs with a channel whose socket is open on the host,
// and answers the channel.
func channelOf(t *testing.T, h *gates.Harness, machine string) string {
	t.Helper()
	var row map[string]any
	if !wait.ForEvery(60*time.Second, 100*time.Millisecond, func() bool {
		row = brokerMachineRow(t, h, machine)
		channel, _ := row["channel"].(string)
		info, err := os.Stat(filepath.Join(channel, "broker.sock"))
		return channel != "" && row["observed"] == "running" && err == nil && info.Mode()&os.ModeSocket != 0
	}) {
		t.Fatalf("docker/%s never ran with its socket open: %v", machine, row)
	}
	channel, _ := row["channel"].(string)
	return channel
}

// socketClient sends requests on a machine's socket from the host, as its guest does.
func socketClient(channel string) *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(channel, "broker.sock"))
		},
	}}
}

func status(t *testing.T, client *http.Client, method, path string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), method, "http://machine"+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

// quantile is the q quantile of the durations, rounded to the microsecond.
func quantile(durations []time.Duration, q float64) time.Duration {
	if len(durations) == 0 {
		return 0
	}
	sorted := slices.Clone(durations)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[int(q*float64(len(sorted)-1))].Round(time.Microsecond)
}

// holds reports which of the tokens the bytes hold.
func holds(data []byte, tokens []string) []string {
	var found []string
	for _, token := range tokens {
		if bytes.Contains(data, []byte(token)) {
			found = append(found, token[:8]+"...")
		}
	}
	return found
}

const brokerApprovals = `- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "access.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.delegation.grant.*", resources: ["*"], scope: user}
`

const brokerCeiling = `layer: ceiling
version: 1
statements:
  - {id: own-gitlab, when: {action: "access.grant.v1", resources: ["access:machine:docker/src/gitlab"]}, effect: allow}
`

func TestBrokeredAccessOnTheLiveEngine(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs brokered access against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	sweepBroker(t, e)
	stop.own("every container, image and volume labelled "+brokerInstance, func() bool {
		sweepBroker(t, e)
		return true
	})
	var rows []string
	var measures []string
	finished := false
	t.Cleanup(func() {
		table := "| Row | What happened | Verdict |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n\n" + strings.Join(measures, "\n") + "\n"
		if ended := unfinished(stop, finished); ended != "" {
			table += fmt.Sprintf("\nNot run: the gate %s after the rows above.\n", ended)
		}
		t.Logf("brokered access on the live engine:\n%s", table)
		if path := os.Getenv("SOMEWHERE_DOCKER_BROKER_RECORD"); path != "" {
			if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
				t.Errorf("write the record: %v", err)
			}
		}
	})
	row := func(name, what string, ok bool) {
		verdict := "pass"
		if !ok {
			verdict = "FAIL"
			t.Errorf("%s: %s", name, what)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s |", name, strings.ReplaceAll(what, "|", "/"), verdict))
	}

	tokens := brokerTokens{
		gitlab: randomToken(t, "glpat-d2-"), basicAPI: randomToken(t, "basicAPI-d2-"),
		proget: randomToken(t, "proget-d2-"), model: randomToken(t, "sk-d2-"),
	}
	t.Setenv("SOMEWHERE_D2_GITLAB", tokens.gitlab)
	t.Setenv("SOMEWHERE_D2_BASIC_API", tokens.basicAPI)
	t.Setenv("SOMEWHERE_D2_PROGET", tokens.proget)
	t.Setenv("SOMEWHERE_D2_MODEL", tokens.model)
	server := startStandIn(t, tokens)
	image := guestImage(t)
	config := `fleet:
  local_name: gate
instances:
  - id: ` + brokerInstance + `
    kind: docker
    configuration:
      image: ` + image + `
      prefix: ` + brokerPrefix + `
      command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
      stop_grace_seconds: 2
`
	access := fmt.Sprintf(`roots: ca.pem
destinations:
  - {name: gitlab, base: %[1]s/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {basic: {user: oauth2}}, methods: [GET, POST], paths: [/]}
  - {name: basic-api, base: %[1]s/basic-api, account: SOMEWHERE_D2_BASIC_API, credential: {basic: {user: %[2]s}}, methods: [GET], paths: [/rest/api/]}
  - {name: proget, base: %[1]s/proget, account: SOMEWHERE_D2_PROGET, credential: {header: X-ApiKey}, methods: [GET], paths: [/]}
  - {name: model, base: %[1]s/model, account: SOMEWHERE_D2_MODEL, credential: {header: x-api-key}, methods: [POST], paths: [/v1/]}
`, server.url, basicAPIUser)
	approvals := brokerApprovals
	h := gates.Start(t, gates.Options{
		Config: config, DockerBundle: true, Approvals: &approvals,
		Files: map[string]string{
			".config/somewhere/ca.pem":                   string(server.ca),
			".config/somewhere/ceilings/own-gitlab.yaml": brokerCeiling,
			".config/somewhere/access.yaml":              access,
			worldFile:                                    "{}",
		},
	})
	d := &killDriver{t: t, h: h, engine: e, schemas: map[string]string{}, stop: stop}
	intents := t.TempDir()

	// Row 1: a machine clones from GitLab and calls the model provider, Basic API and ProGet, with
	// no token in its filesystem or environment.
	d.made("src")
	if op := d.run("start-src", "machine.start.v1", machineArg("src")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("start src: %s", op.State)
	}
	channel := channelOf(t, h, "src")
	for _, destination := range []string{"gitlab", "model", "basic-api", "proget"} {
		r := forge(h, intents, "access", "grant", "docker/src", destination, "--key", "grant-src-"+destination)
		row("grant "+destination+" with forge access grant", strings.TrimSpace(r.stdout), r.err == nil)
	}
	if _, ok := guest(t, "src", "sw-guestd --forward-broker "+brokerSocket+" >/dev/null 2>&1 &"); !ok {
		t.Fatal("the forwarder did not start in the guest")
	}
	awaitListening(t, forwarderListen, func() string { out, _ := guest(t, "src", "cat /proc/net/tcp"); return out })
	out, ok := guest(t, "src", "git clone -q http://127.0.0.1:7700/gitlab/group/repo.git /root/repo && cat /root/repo/README")
	row("git clone through the broker", strings.TrimSpace(out), ok && strings.Contains(out, "brokered"))
	out, ok = guest(t, "src", `wget -qO- --header 'Content-Type: application/json' --post-data '{"prompt": "hi"}' http://127.0.0.1:7700/model/v1/messages`)
	row("the model provider through the broker", strings.TrimSpace(out), ok && strings.Contains(out, "brokered"))
	out, ok = guest(t, "src", "wget -qO- http://127.0.0.1:7700/basic-api/rest/api/2/myself && wget -qO- http://127.0.0.1:7700/proget/nuget/feed/")
	row("Basic API and ProGet through the broker", strings.TrimSpace(out), ok && strings.Contains(out, "basic-api") && strings.Contains(out, "proget"))
	exported := dockerCLI(t, "export", brokerPrefix+"src")
	inspected := dockerCLI(t, "inspect", brokerPrefix+"src")
	environment, _ := guest(t, "src", "env; cat /proc/1/environ")
	found := holds(append(append(exported, inspected...), environment...), tokens.all())
	row("no token in the machine's filesystem, configuration or environment",
		fmt.Sprintf("%d bytes of filesystem searched; tokens found: %v", len(exported), found), len(found) == 0)

	// Row 2: a request that carries its own credential is refused and never reaches GitLab.
	out, _ = guest(t, "src", "wget -qO- --header 'PRIVATE-TOKEN: guest-own-token' http://127.0.0.1:7700/gitlab/api/v4/user 2>&1; true")
	client := socketClient(channel)
	code, body := 0, ""
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://machine/gitlab/api/v4/user", nil)
	request.Header.Set("PRIVATE-TOKEN", "guest-own-token")
	if response, err := client.Do(request); err == nil {
		raw, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		code, body = response.StatusCode, string(raw)
	}
	row("a request with its own credential is refused", fmt.Sprintf("guest: %s; host: %d %s", strings.TrimSpace(out), code, body),
		code == http.StatusForbidden && strings.Contains(body, "SW_ACCESS_CREDENTIAL_SENT") && !server.saw("guest-own-token"))

	// Row 3: revocation is the next request, over at least 100 revocations.
	var latencies []time.Duration
	refusedNext := 0
	for i := range revocations {
		if op := d.run(fmt.Sprintf("grant-proget-%d", i), "access.grant.v1", map[string]any{"machine": "docker/src", "destination": "proget"}); op.State != contract.OperationStateSucceeded {
			t.Fatalf("grant %d: %s", i, op.State)
		}
		if c, b := status(t, client, http.MethodGet, "/proget/feed"); c != http.StatusOK {
			t.Fatalf("granted request %d: %d %s", i, c, b)
		}
		op := d.run(fmt.Sprintf("revoke-proget-%d", i), "access.revoke.v1", map[string]any{"machine": "docker/src", "destination": "proget"})
		at := time.Now()
		if op.State != contract.OperationStateSucceeded {
			t.Fatalf("revoke %d: %s", i, op.State)
		}
		c, b := status(t, client, http.MethodGet, "/proget/feed")
		latencies = append(latencies, time.Since(at))
		if c == http.StatusForbidden && strings.Contains(b, "SW_ACCESS_NOT_GRANTED") {
			refusedNext++
		}
	}
	out, _ = guest(t, "src", "wget -qO- http://127.0.0.1:7700/proget/feed 2>&1; true")
	row("revoking the grant fails the next request",
		fmt.Sprintf("%d of %d revocations refused the next request; from the guest after the last: %s", refusedNext, revocations, strings.TrimSpace(out)),
		refusedNext == revocations)
	measures = append(measures, fmt.Sprintf("Revocation, from the revoke's settled result read by the client to the first refused request, over %d revocations: p50 %s, p95 %s, max %s.",
		revocations, quantile(latencies, 0.5), quantile(latencies, 0.95), quantile(latencies, 1)))

	// Row 4: the time the broker adds, against a direct call to the same server.
	if op := d.run("grant-proget-overhead", "access.grant.v1", map[string]any{"machine": "docker/src", "destination": "proget"}); op.State != contract.OperationStateSucceeded {
		t.Fatalf("grant for the overhead: %s", op.State)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(server.ca)
	direct := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	var brokered, straight []time.Duration
	for range overheadRequests {
		start := time.Now()
		if c, b := status(t, client, http.MethodGet, "/proget/feed"); c != http.StatusOK {
			t.Fatalf("brokered: %d %s", c, b)
		}
		brokered = append(brokered, time.Since(start))
		request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.url+"/proget/feed", nil)
		request.Header.Set("X-ApiKey", tokens.proget)
		start = time.Now()
		response, err := direct.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		straight = append(straight, time.Since(start))
	}
	measures = append(measures, fmt.Sprintf("A request through the broker, %d each way with connections kept: p50 %s and p95 %s, against p50 %s and p95 %s direct; the broker adds %s at p50 and %s at p95.",
		overheadRequests, quantile(brokered, 0.5), quantile(brokered, 0.95), quantile(straight, 0.5), quantile(straight, 0.95),
		quantile(brokered, 0.5)-quantile(straight, 0.5), quantile(brokered, 0.95)-quantile(straight, 0.95)))

	// Row 5: a copy made from a capture of the machine holds no grant and cannot reach the
	// source's socket; the machine made again from the capture under its own name holds none
	// of the grant of the one before it.
	if op := d.run("stop-src", "machine.stop.v1", machineArg("src")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("stop src: %s", op.State)
	}
	seal := d.sealedCheckpoint("checkpoint-src", "src")
	capture, _ := sealOf(t, h, seal)["capture"].(map[string]any)
	inner, _ := capture["capture"].(map[string]any)
	captureImage, _ := inner["image"].(string)
	op := d.run("fork-src", "machine.fork.v1", map[string]any{"machine": "docker/src", "copies": []string{"cp1"}, "checkpoint": seal})
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("fork: %s", op.State)
	}
	copyChannel := channelOf(t, h, "cp1")
	mounts, _ := guest(t, "cp1", "ls -A /run/forge; grep ' /run/forge ' /proc/self/mounts")
	copyStatus, copyBody := status(t, socketClient(copyChannel), http.MethodGet, "/gitlab/api/v4/user")
	row("a fork's copy has its own socket and no grant",
		fmt.Sprintf("its channel %s, not the source's %s; in the copy: %s; a request: %d %s", filepath.Base(copyChannel), filepath.Base(channel), strings.Join(strings.Fields(mounts), " "), copyStatus, copyBody),
		copyChannel != channel && copyStatus == http.StatusForbidden && strings.Contains(copyBody, "SW_ACCESS_NOT_GRANTED"))
	if op := d.run("delete-src", "machine.delete.v1", map[string]any{"machine": "docker/src", "force": true}); op.State != contract.OperationStateSucceeded {
		t.Fatalf("delete src: %s", op.State)
	}
	if op := d.run("create-src-again", "machine.create.v1", map[string]any{"machine": "docker/src", "from": captureImage}); op.State != contract.OperationStateSucceeded {
		t.Fatalf("create src again from %s: %s", captureImage, op.State)
	}
	if op := d.run("start-src-again", "machine.start.v1", machineArg("src")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("start src again: %s", op.State)
	}
	again := channelOf(t, h, "src")
	againStatus, againBody := status(t, socketClient(again), http.MethodGet, "/gitlab/api/v4/user")
	row("the machine made again from its capture holds no grant of the one before it",
		fmt.Sprintf("its channel %s, the first's %s; a request under the first's grant: %d %s", filepath.Base(again), filepath.Base(channel), againStatus, againBody),
		again != channel && againStatus == http.StatusForbidden && strings.Contains(againBody, "SW_ACCESS_EPOCH"))

	// Row 6: the reusable base, the capture of the machine that held grants and cloned
	// through them, holds no credential.
	saved := dockerCLI(t, "image", "save", captureImage)
	found = holds(saved, tokens.all())
	row("a reusable base built from a machine with grants holds no credential",
		fmt.Sprintf("%d bytes of the capture searched; tokens found: %v", len(saved), found), len(found) == 0 && len(saved) > 0)

	// Row 7: an agent run's grant outside its ceiling is denied without an ask.
	r := forge(h, intents, "agent", "grant", "--ceiling", "own-gitlab", "--expires", "1h", "--run", "agent:claude/run-d2")
	var granted struct {
		Delegation struct {
			GrantedBy string `json:"granted_by"`
		} `json:"delegation"`
	}
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &granted) != nil || granted.Delegation.GrantedBy == "" {
		t.Fatalf("forge agent grant: %v\n%s%s", r.err, r.stdout, r.stderr)
	}
	r = forge(h, intents, "mcp", "call", "access.grant.v1", `{"machine": "docker/src", "destination": "model"}`, "--key", "run-grant-model", "--delegation", granted.Delegation.GrantedBy)
	decided, data, _ := h.Do(http.MethodGet, "/v1/views/decisions", nil)
	asks := strings.Count(string(data), "access.grant.v1")
	text := strings.Join(strings.Fields(r.stdout+" "+r.stderr), " ")
	row("an agent run's grant outside its ceiling is denied without an ask",
		fmt.Sprintf("%s; asks naming access.grant.v1 in the decisions View (%d): %d", text, decided, asks),
		strings.Contains(text, "SW_DECISION_CEILING") && asks == 0)

	// The access View, through forge access list.
	r = forge(h, intents, "access", "list", "-o", "json")
	row("forge access list reads the access View", fmt.Sprintf("%d bytes", len(r.stdout)), r.err == nil && strings.Contains(r.stdout, "grant:machine:docker/src/gitlab") && !slices.ContainsFunc(tokens.all(), func(k string) bool { return strings.Contains(r.stdout, k) }))
	measures = append(measures, fmt.Sprintf("The stand-in served gitlab %d, model %d, basic-api %d and proget %d requests.", server.count("gitlab"), server.count("model"), server.count("basic-api"), server.count("proget")))
	finished = true
}

// awaitListening waits past a connection on the port and another port's listener for one that opens late.
func TestAwaitListeningWaitsForAListenerThatOpensLate(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	local, reads := fmt.Sprintf("0100007F:%04X", port), 0
	awaitListening(t, local, func() string {
		if reads++; reads > 1 {
			text, err := os.ReadFile("/proc/net/tcp")
			if err != nil {
				t.Skip("no /proc/net/tcp on this host")
			}
			return string(text)
		}
		late, err := net.Listen("tcp", probe.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = late.Close() })
		return fmt.Sprintf("0: %s 0100007F:9C40 01\n1: 0100007F:%04X 00000000:0000 0A\n", local, port+1)
	})
	if reads < 2 {
		t.Fatal("the wait took a connection or another port's listener for the listener")
	}
}
