package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// keptFor is how long the cloud keeps a write's record under its Idempotency-Key.
const keptFor = 24 * time.Hour

type machine struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	State      string            `json:"state"`
	Generation uint64            `json:"generation"`
	Labels     map[string]string `json:"labels"`
	CreatedAt  time.Time         `json:"created_at"`
}

type capture struct {
	ID        string            `json:"id"`
	Machine   string            `json:"machine"`
	Labels    map[string]string `json:"labels"`
	CreatedAt time.Time         `json:"created_at"`
}

type operation struct {
	Key         string          `json:"key"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Fingerprint string          `json:"-"`
	Status      int             `json:"status"`
	Response    json.RawMessage `json:"response"`
	At          time.Time       `json:"at"`
}

type state struct {
	Revision   uint64                `json:"revision"`
	Next       uint64                `json:"next"`
	Machines   map[string]*machine   `json:"machines"`
	Captures   map[string]*capture   `json:"captures"`
	Operations map[string]*operation `json:"operations"`
	// Fingerprints of the operations, kept apart so a record read back names none.
	Fingerprints map[string]string `json:"fingerprints"`
}

type cloud struct {
	mu    sync.Mutex
	path  string
	disks string
	token string
	st    state
	now   func() time.Time
}

func openCloud(path, disks, token string) (*cloud, error) {
	c := &cloud{path: path, disks: disks, token: token, now: time.Now}
	c.st = state{Machines: map[string]*machine{}, Captures: map[string]*capture{}, Operations: map[string]*operation{}, Fingerprints: map[string]string{}}
	text, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(text, &c.st); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	for key, op := range c.st.Operations {
		op.Fingerprint = c.st.Fingerprints[key]
	}
	return c, os.MkdirAll(disks, 0o700)
}

// save writes the state through a new file renamed over the old, so a killed cloud keeps the
// last whole state.
func (c *cloud) save() error {
	c.st.Fingerprints = map[string]string{}
	for key, op := range c.st.Operations {
		c.st.Fingerprints[key] = op.Fingerprint
	}
	text, err := json.Marshal(c.st)
	if err != nil {
		return err
	}
	next := c.path + ".next"
	if err := os.WriteFile(next, text, 0o600); err != nil { //nolint:forbidigo // debt(files): stages the test cloud's state with no fsync
		return err
	}
	return os.Rename(next, c.path) //nolint:forbidigo // debt(files): hand-rolled rename of the test cloud's state, no fsync
}

type failure struct {
	Error    string `json:"error"`
	Message  string `json:"message"`
	State    string `json:"state,omitempty"`
	Revision uint64 `json:"revision,omitempty"`
}

func fail(status int, code, message string) (int, any) {
	return status, failure{Error: code, Message: message}
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (c *cloud) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/machines", c.read(c.listMachines))
	mux.HandleFunc("GET /v1/machines/{name}", c.read(c.getMachine))
	mux.HandleFunc("GET /v1/captures", c.read(c.listCaptures))
	mux.HandleFunc("GET /v1/operations/{key}", c.read(c.getOperation))
	mux.HandleFunc("POST /v1/machines", c.write(c.create))
	mux.HandleFunc("DELETE /v1/machines/{name}", c.write(c.remove))
	mux.HandleFunc("POST /v1/machines/{name}/start", c.write(c.transition("running")))
	mux.HandleFunc("POST /v1/machines/{name}/stop", c.write(c.transition("stopped")))
	mux.HandleFunc("POST /v1/machines/{name}/run", c.write(c.run))
	mux.HandleFunc("POST /v1/machines/{name}/captures", c.write(c.capture))
	mux.HandleFunc("POST /v1/captures/{id}/restore", c.write(c.restore))
	mux.HandleFunc("DELETE /v1/captures/{id}", c.write(c.retire))
	return c.authorised(mux)
}

func (c *cloud) authorised(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		given, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(given), []byte(c.token)) != 1 {
			reply(w, http.StatusUnauthorized, failure{Error: "unauthorized", Message: "a bearer token is required"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c *cloud) read(f func(r *http.Request) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		status, body := f(r)
		c.mu.Unlock()
		reply(w, status, body)
	}
}

// write runs one write under its Idempotency-Key: the same key and request answer the
// record kept, and the same key with another request is refused.
func (c *cloud) write(f func(r *http.Request, body []byte) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" || len(key) > 255 {
			reply(w, http.StatusBadRequest, failure{Error: "key_required", Message: "every write takes an Idempotency-Key header of 1 to 255 characters"})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			reply(w, http.StatusBadRequest, failure{Error: "bad_request", Message: err.Error()})
			return
		}
		sum := sha256.Sum256(body)
		fingerprint := r.Method + " " + r.URL.RequestURI() + " " + hex.EncodeToString(sum[:])
		c.mu.Lock()
		defer c.mu.Unlock()
		c.expire()
		if op, ok := c.st.Operations[key]; ok {
			if op.Fingerprint != fingerprint {
				reply(w, http.StatusUnprocessableEntity, failure{Error: "key_conflict", Message: "this Idempotency-Key was used for another request: " + op.Method + " " + op.Path})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(op.Status)
			_, _ = w.Write(op.Response)
			return
		}
		status, answer := f(r, body)
		response, err := json.Marshal(answer)
		if err != nil {
			reply(w, http.StatusInternalServerError, failure{Error: "internal", Message: err.Error()})
			return
		}
		c.st.Operations[key] = &operation{Key: key, Method: r.Method, Path: r.URL.RequestURI(), Fingerprint: fingerprint, Status: status, Response: response, At: c.now().UTC()}
		if err := c.save(); err != nil {
			reply(w, http.StatusInternalServerError, failure{Error: "internal", Message: "the state was not saved: " + err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(append(response, '\n'))
	}
}

func (c *cloud) expire() {
	cut := c.now().Add(-keptFor)
	for key, op := range c.st.Operations {
		if op.At.Before(cut) {
			delete(c.st.Operations, key)
		}
	}
}

func (c *cloud) changed() uint64 {
	c.st.Revision++
	return c.st.Revision
}

func (c *cloud) nextID(prefix string) string {
	c.st.Next++
	return prefix + strconv.FormatUint(c.st.Next, 10)
}

func matches(labels map[string]string, filters []string) bool {
	for _, f := range filters {
		k, v, _ := strings.Cut(f, "=")
		if labels[k] != v {
			return false
		}
	}
	return true
}

func (c *cloud) listMachines(r *http.Request) (int, any) {
	list := []*machine{}
	for _, m := range c.st.Machines {
		if matches(m.Labels, r.URL.Query()["label"]) {
			list = append(list, m)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return http.StatusOK, map[string]any{"revision": c.st.Revision, "machines": list}
}

func (c *cloud) getMachine(r *http.Request) (int, any) {
	m, ok := c.st.Machines[r.PathValue("name")]
	if !ok {
		return fail(http.StatusNotFound, "machine_absent", "no machine is named "+r.PathValue("name"))
	}
	return http.StatusOK, m
}

func (c *cloud) listCaptures(r *http.Request) (int, any) {
	list := []*capture{}
	for _, k := range c.st.Captures {
		if matches(k.Labels, r.URL.Query()["label"]) {
			list = append(list, k)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return http.StatusOK, map[string]any{"revision": c.st.Revision, "captures": list}
}

func (c *cloud) getOperation(r *http.Request) (int, any) {
	c.expire()
	op, ok := c.st.Operations[r.PathValue("key")]
	if !ok {
		return http.StatusNotFound, failure{Error: "operation_absent", Message: "no write was made under this key; the cloud keeps every key 24 hours", Revision: c.st.Revision}
	}
	return http.StatusOK, op
}

type createBody struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
}

func validName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		plain := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_'
		if !plain {
			return false
		}
	}
	return true
}

func (c *cloud) create(_ *http.Request, body []byte) (int, any) {
	var in createBody
	if err := json.Unmarshal(body, &in); err != nil || !validName(in.Name) {
		return fail(http.StatusBadRequest, "bad_request", `a create takes {"name": a-z, 0-9, ., _ and -, "labels": {}}`)
	}
	if _, taken := c.st.Machines[in.Name]; taken {
		return fail(http.StatusConflict, "name_taken", in.Name+" is already a machine")
	}
	m := &machine{ID: c.nextID("m-"), Name: in.Name, State: "stopped", Generation: c.changed(), Labels: in.Labels, CreatedAt: c.now().UTC()}
	if m.Labels == nil {
		m.Labels = map[string]string{}
	}
	if err := os.MkdirAll(filepath.Join(c.disks, m.ID), 0o700); err != nil {
		return fail(http.StatusInternalServerError, "internal", err.Error())
	}
	c.st.Machines[m.Name] = m
	return http.StatusCreated, m
}

func (c *cloud) remove(r *http.Request, _ []byte) (int, any) {
	m, ok := c.st.Machines[r.PathValue("name")]
	if !ok {
		return fail(http.StatusNotFound, "machine_absent", "no machine is named "+r.PathValue("name"))
	}
	if g := r.URL.Query().Get("generation"); g != "" && g != strconv.FormatUint(m.Generation, 10) {
		return http.StatusConflict, failure{Error: "generation_changed", Message: fmt.Sprintf("%s is at generation %d", m.Name, m.Generation), State: m.State}
	}
	if m.State == "running" {
		return http.StatusConflict, failure{Error: "machine_running", Message: m.Name + " is running; stop it first", State: m.State}
	}
	c.changed()
	delete(c.st.Machines, m.Name)
	_ = os.RemoveAll(filepath.Join(c.disks, m.ID))
	return http.StatusOK, m
}

func (c *cloud) transition(to string) func(*http.Request, []byte) (int, any) {
	return func(r *http.Request, _ []byte) (int, any) {
		m, ok := c.st.Machines[r.PathValue("name")]
		if !ok {
			return fail(http.StatusNotFound, "machine_absent", "no machine is named "+r.PathValue("name"))
		}
		changed := m.State != to
		if changed {
			m.State = to
			m.Generation = c.changed()
		}
		return http.StatusOK, map[string]any{"machine": m, "changed": changed}
	}
}

type runBody struct {
	Argv           []string `json:"argv"`
	Dir            string   `json:"dir"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

func (c *cloud) run(r *http.Request, body []byte) (int, any) {
	var in runBody
	if err := json.Unmarshal(body, &in); err != nil || len(in.Argv) == 0 {
		return fail(http.StatusBadRequest, "bad_request", `a run takes {"argv": [...], "dir": a relative directory, "timeout_seconds": n}`)
	}
	m, ok := c.st.Machines[r.PathValue("name")]
	if !ok {
		return fail(http.StatusNotFound, "machine_absent", "no machine is named "+r.PathValue("name"))
	}
	if m.State != "running" {
		return http.StatusConflict, failure{Error: "not_running", Message: m.Name + " is " + m.State + "; nothing ran", State: m.State}
	}
	home := filepath.Join(c.disks, m.ID)
	dir := filepath.Join(home, filepath.Clean("/"+in.Dir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(http.StatusInternalServerError, "internal", err.Error())
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	command := exec.CommandContext(ctx, in.Argv[0], in.Argv[1:]...) //nolint:forbidigo // debt(process): the test cloud double runs a requested argv outside a group
	command.Dir = dir
	command.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	status := 0
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return fail(http.StatusBadRequest, "not_started", err.Error())
		}
		status = exit.ExitCode()
	}
	return http.StatusOK, map[string]any{"status": status, "stdout": stdout.String(), "stderr": stderr.String()}
}

// copyTree replaces the directory to with a copy of the regular files under from, each read and
// written through a root, so a link under either cannot lead outside it.
func copyTree(from, to string) error {
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	source, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	target, err := os.OpenRoot(to)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	return fs.WalkDir(source.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case path == ".":
			return nil
		case d.IsDir():
			return target.MkdirAll(path, 0o700)
		case !d.Type().IsRegular():
			return nil
		}
		data, err := source.ReadFile(path)
		if err != nil {
			return err
		}
		return target.WriteFile(path, data, 0o600)
	})
}

func (c *cloud) capture(r *http.Request, _ []byte) (int, any) {
	m, ok := c.st.Machines[r.PathValue("name")]
	if !ok {
		return fail(http.StatusNotFound, "machine_absent", "no machine is named "+r.PathValue("name"))
	}
	if m.State == "running" {
		return http.StatusConflict, failure{Error: "machine_running", Message: m.Name + " is running; a capture takes a stopped machine", State: m.State}
	}
	k := &capture{ID: c.nextID("c-"), Machine: m.Name, Labels: map[string]string{}, CreatedAt: c.now().UTC()}
	for key, value := range m.Labels {
		k.Labels[key] = value
	}
	if err := copyTree(filepath.Join(c.disks, m.ID), filepath.Join(c.disks, k.ID)); err != nil {
		return fail(http.StatusInternalServerError, "internal", err.Error())
	}
	c.changed()
	c.st.Captures[k.ID] = k
	return http.StatusCreated, k
}

type restoreBody struct {
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels"`
	InPlace    bool              `json:"in_place"`
	Generation *uint64           `json:"generation"`
}

func (c *cloud) restore(r *http.Request, body []byte) (int, any) {
	var in restoreBody
	if err := json.Unmarshal(body, &in); err != nil || !validName(in.Name) {
		return fail(http.StatusBadRequest, "bad_request", `a restore takes {"name": ..., "labels": {}} or {"name": ..., "in_place": true, "generation": n}`)
	}
	k, ok := c.st.Captures[r.PathValue("id")]
	if !ok {
		return fail(http.StatusNotFound, "capture_absent", "no capture is "+r.PathValue("id"))
	}
	if in.InPlace {
		m, ok := c.st.Machines[in.Name]
		if !ok {
			return fail(http.StatusNotFound, "machine_absent", "no machine is named "+in.Name)
		}
		if in.Generation != nil && *in.Generation != m.Generation {
			return http.StatusConflict, failure{Error: "generation_changed", Message: fmt.Sprintf("%s is at generation %d", m.Name, m.Generation), State: m.State}
		}
		if m.State == "running" {
			return http.StatusConflict, failure{Error: "machine_running", Message: m.Name + " is running; a restore in place takes a stopped machine", State: m.State}
		}
		if err := copyTree(filepath.Join(c.disks, k.ID), filepath.Join(c.disks, m.ID)); err != nil {
			return fail(http.StatusInternalServerError, "internal", err.Error())
		}
		m.Generation = c.changed()
		return http.StatusOK, m
	}
	if _, taken := c.st.Machines[in.Name]; taken {
		return fail(http.StatusConflict, "name_taken", in.Name+" is already a machine")
	}
	m := &machine{ID: c.nextID("m-"), Name: in.Name, State: "stopped", Generation: c.changed(), Labels: in.Labels, CreatedAt: c.now().UTC()}
	if m.Labels == nil {
		m.Labels = map[string]string{}
	}
	if err := copyTree(filepath.Join(c.disks, k.ID), filepath.Join(c.disks, m.ID)); err != nil {
		return fail(http.StatusInternalServerError, "internal", err.Error())
	}
	c.st.Machines[m.Name] = m
	return http.StatusCreated, m
}

func (c *cloud) retire(r *http.Request, _ []byte) (int, any) {
	k, ok := c.st.Captures[r.PathValue("id")]
	if !ok {
		return fail(http.StatusNotFound, "capture_absent", "no capture is "+r.PathValue("id"))
	}
	c.changed()
	delete(c.st.Captures, k.ID)
	_ = os.RemoveAll(filepath.Join(c.disks, k.ID))
	return http.StatusOK, k
}
