package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// Root Intents as the client-runtime contract keeps them (core-and-federation.md,
// "Clients"; kernel.md, "Intent"). Before the CLI sends a root Intent it writes it, with
// the accepting authority from the daemon View, the capability, the schema digest, the
// payload digest and the arguments, to intents/<key>.json under its state directory.
// The daemon's answer removes the file, whether it accepted the Intent or refused it,
// since either way the CLI then knows what happened. A file left behind is an Intent
// whose answer was lost, because the CLI or the daemon stopped mid-request; the next
// command that opens the daemon reconciles it by key at the recorded authority only. A
// key the daemon holds names its Operation, and one it does not was never accepted; both
// are reported and the file removed, and neither is sent again. Another daemon answering
// is reconciliation_required: reported, the file kept, nothing sent.
//
// The readings picked where the plan is open:
//
//   - A key is cli-<ULID>, or --key, which a person repeats to retry: a command with an
//     explicit key first asks the daemon for the Operation that key names and follows it,
//     so a retry after the first command was killed never submits again, even when the
//     machine's resource Generation moved because the first command's wake ran.
//   - The input schema digest is negotiated before anything is sent: the CLI reads the
//     capability's schema_in from the daemon's registry View, fetches that schema
//     document, checks its digest and that it declares every argument the CLI sends and
//     that the arguments hold every member it requires, and sends the Intent with it. A
//     capability the registry does not list is unknown-capability, and nothing is sent.
//   - A request that does not reach the daemon, or whose answer is lost, is retried by
//     key at the same authority for daemonRetryWait: the key is looked up, and the Intent
//     is sent again only when the daemon answers that it does not hold it.

// daemonAccess is how a command reaches forged: the socket, the directory the root
// Intents are persisted in, and where reconciliation reports go.
type daemonAccess struct {
	intents         string
	report          io.Writer
	client          daemonClient
	contextName     string
	localHost       string
	hostDiagCollect func(context.Context) hostDiagFacts
	// transfers, when set, is how many chunks of files may be on their way at once over every
	// copy of this access. Each one is held in memory, several times over, until it is taken.
	transfers chan struct{}
}

// takeTransfer waits for room for one more chunk, and returns what gives it back.
func (d daemonAccess) takeTransfer(ctx context.Context) (release func(), err error) {
	if d.transfers == nil {
		return func() {}, nil
	}
	select {
	case d.transfers <- struct{}{}:
		return func() { <-d.transfers }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func newDaemonAccess(socket, intents string, report io.Writer) daemonAccess {
	client := newDaemonClient(socket)
	if strings.TrimSpace(intents) != "" {
		client = client.withSchemaCacheDir(filepath.Dir(intents))
	}
	return daemonAccess{intents: intents, report: report, client: client}
}

// withWriteIntent returns a copy whose client preserves write-safe daemon-unavailable
// hints across all pre-flight GETs and follow calls performed by a write command.
func (d daemonAccess) withWriteIntent() daemonAccess {
	d.client = d.client.withWriteIntent()
	return d
}

// defaultIntentDir is intents/ beside the daemon's store and socket.
func defaultIntentDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "somewhere", "intents")
}

// pendingIntent is a root Intent as the CLI persists it before sending.
type pendingIntent struct {
	Intent  contract.Intent `json:"intent"`
	Written time.Time       `json:"written_at"`
}

// intentKeyPattern is what --key accepts: a filename and an Intent key at once.
var intentKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// newIntentKey is cli-<ULID>.
func newIntentKey() (string, error) {
	id, err := kernel.NewIDs(time.Now, rand.Reader).New("cli")
	if err != nil {
		return "", err
	}
	return "cli-" + strings.TrimPrefix(id, "cli_"), nil
}

func (d daemonAccess) intentPath(key string) string { return filepath.Join(d.intents, key+".json") }

func (d daemonAccess) intentLockPath(key string) string {
	return filepath.Join(d.intents, key+".lock")
}

// tryLockIntent acquires a non-blocking exclusive advisory flock on intents/<key>.lock.
// It returns (unlock, true, nil) when acquired, or (nil, false, nil) when another live
// process holds the lock (for example an in-flight writer). Calling unlock removes the
// .lock file if the paired .json file is gone, then unlocks and closes the descriptor.
func (d daemonAccess) tryLockIntent(key string) (func(), bool, error) {
	if err := os.MkdirAll(d.intents, 0o700); err != nil {
		return nil, false, err
	}
	lockPath := d.intentLockPath(key)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the CLI's own state directory.
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, err
	}
	unlocked := false
	unlock := func() {
		if unlocked {
			return
		}
		unlocked = true
		if _, statErr := os.Stat(d.intentPath(key)); errors.Is(statErr, os.ErrNotExist) {
			_ = os.Remove(lockPath)
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return unlock, true, nil
}

// lockIntent acquires an exclusive advisory flock for an in-flight root Intent write.
func (d daemonAccess) lockIntent(key string) (func(), error) {
	unlock, ok, err := d.tryLockIntent(key)
	if err != nil {
		return nil, clierror.New("SW_INTENT_PERSIST_FAILED", "cannot lock the Intent before sending it").WithCause(err)
	}
	if !ok {
		return nil, clierror.New("SW_INTENT_IN_FLIGHT", fmt.Sprintf("the Intent %s is already in flight in another process", key))
	}
	return unlock, nil
}

func (d daemonAccess) persist(in contract.Intent) error {
	data, err := json.MarshalIndent(pendingIntent{Intent: in, Written: time.Now().UTC()}, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(d.intentPath(in.Key), append(data, '\n'), 0o600, 0o700); err != nil {
		return clierror.New("SW_INTENT_PERSIST_FAILED", "cannot record the Intent before sending it").WithCause(err)
	}
	return nil
}

func (d daemonAccess) forget(key string) {
	_ = os.Remove(d.intentPath(key))
}

type lockedPendingIntent struct {
	pending pendingIntent
	unlock  func()
}

// pendingLocked returns every orphaned persisted root Intent (skipping any whose advisory
// lock is currently held by a live writer), oldest first, keeping each lock held until its
// caller finishes reconciling it.
func (d daemonAccess) pendingLocked() ([]lockedPendingIntent, error) {
	names, err := filepath.Glob(filepath.Join(d.intents, "*.json"))
	if err != nil || len(names) == 0 {
		return nil, err
	}
	var out []lockedPendingIntent
	releaseAll := func() {
		for _, item := range out {
			item.unlock()
		}
	}
	for _, name := range names {
		key := strings.TrimSuffix(filepath.Base(name), ".json")
		unlock, acquired, err := d.tryLockIntent(key)
		if err != nil {
			releaseAll()
			return nil, err
		}
		if !acquired {
			// Another live process currently owns this in-flight Intent; leave it alone.
			continue
		}
		data, err := os.ReadFile(name) // #nosec G304 -- the CLI's own state directory.
		if err != nil {
			unlock()
			if errors.Is(err, os.ErrNotExist) {
				// The writer completed and removed the file right before we acquired the lock.
				continue
			}
			releaseAll()
			return nil, err
		}
		var p pendingIntent
		if err := json.Unmarshal(data, &p); err != nil || p.Intent.Key == "" {
			_, _ = fmt.Fprintf(d.report, "sw: %s is not a persisted Intent; left as it is\n", name)
			unlock()
			continue
		}
		out = append(out, lockedPendingIntent{pending: p, unlock: unlock})
	}
	slices.SortFunc(out, func(a, b lockedPendingIntent) int { return a.pending.Written.Compare(b.pending.Written) })
	return out, nil
}

// reconcile settles every orphaned persisted root Intent whose answer was lost, by key at
// its recorded authority, and reports each. Intents actively held by another live process
// are skipped untouched. It sends nothing.
func (d daemonAccess) reconcile(ctx context.Context) error {
	pending, err := d.pendingLocked()
	if err != nil || len(pending) == 0 {
		return err
	}
	defer func() {
		for _, item := range pending {
			item.unlock()
		}
	}()
	d = d.withWriteIntent()
	now, err := d.client.freshAuthority(ctx)
	if err != nil {
		return err
	}
	for _, item := range pending {
		in := item.pending.Intent
		if in.Authority != now {
			_, _ = fmt.Fprintf(d.report, "sw: reconciliation_required: the Intent %s belongs to %s, and %s answers on the socket now; it was not sent, and %s is kept\n",
				in.Key, in.Authority, now, d.intentPath(in.Key))
			item.unlock()
			continue
		}
		op, found, err := d.client.lookup(ctx, in.Key)
		if err != nil {
			return err
		}
		if found {
			_, _ = fmt.Fprintf(d.report, "sw: the Intent %s (%s) whose answer was lost names %s, %s\n", in.Key, in.Capability, op.ID, op.State)
		} else {
			_, _ = fmt.Fprintf(d.report, "sw: the Intent %s (%s) was never accepted by %s; it was not sent again\n", in.Key, in.Capability, now)
		}
		d.forget(in.Key)
		item.unlock()
	}
	return nil
}

// errIntentKeyUsed reports an explicit key that already names another Intent.
func errIntentKeyUsed(key string, op contract.Operation) error {
	return clierror.New("SW_INTENT_KEY_USED", fmt.Sprintf("the key %s already names %s, a %s Intent for other arguments", key, op.ID, op.Capability)).
		WithOperation(op.ID).
		WithHint("Choose another --key, or leave it out for a fresh one.")
}

// intentArgumentsMatch reports whether an existing Operation's arguments match incoming
// arguments by canonical JSON digest. The auto-populated optimistic-concurrency
// `resource_generation` precondition is ignored ONLY when both maps carry it, so a
// --key retry of `fleet wake` after the machine's Generation moved still follows the
// original Operation, while any differing user argument (port, share_id, machine, etc.)
// is rejected as SW_INTENT_KEY_USED.
func intentArgumentsMatch(existing *map[string]any, incoming map[string]any) bool {
	if existing == nil {
		return false
	}
	a := make(map[string]any, len(*existing))
	for k, v := range *existing {
		a[k] = v
	}
	b := make(map[string]any, len(incoming))
	for k, v := range incoming {
		b[k] = v
	}
	_, hasGenA := a["resource_generation"]
	_, hasGenB := b["resource_generation"]
	if hasGenA && hasGenB {
		delete(a, "resource_generation")
		delete(b, "resource_generation")
	}
	da, errA := kernel.DigestOf(a)
	db, errB := kernel.DigestOf(b)
	return errA == nil && errB == nil && da == db
}

// submitRoot sends a root Intent for capability with arguments under key, persisting it
// first, and returns the Operation it names, whether it was accepted now, and the
// authority that holds it. With explicit, a key the daemon already holds for the same
// capability and canonical arguments names that Operation without sending anything.
func (d daemonAccess) submitRoot(ctx context.Context, capability, key string, explicit bool, arguments map[string]any) (contract.Operation, bool, string, error) {
	d = d.withWriteIntent()
	authority, err := d.client.authority(ctx)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	if explicit {
		op, found, err := d.client.lookup(ctx, key)
		if err != nil {
			return contract.Operation{}, false, "", err
		}
		if found {
			if op.Capability != capability || !intentArgumentsMatch(op.Arguments, arguments) {
				return contract.Operation{}, false, "", errIntentKeyUsed(key, op)
			}
			return d.client.settled(ctx, op), false, authority, nil
		}
	}
	raw, err := json.Marshal(arguments)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	payload, err := kernel.DigestOf(json.RawMessage(raw))
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	schema, err := d.negotiate(ctx, capability, arguments)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	in := contract.Intent{
		ContractVersion: contract.ContractVersionV9, Key: key, Capability: capability, Authority: authority,
		Schema: schema, Arguments: arguments, PayloadDigest: string(payload),
	}
	unlock, err := d.lockIntent(key)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	defer unlock()
	if err := d.persist(in); err != nil {
		return contract.Operation{}, false, "", err
	}
	op, accepted, err := d.send(ctx, in)
	if err != nil && isSchemaMismatchRefusal(err) {
		// Invalidate cached capability -> schema_in digest on an explicit daemon
		// schema mismatch refusal and re-negotiate + resend once (safe: the
		// daemon explicitly refused the Intent without executing it).
		d.forget(key)
		d.client.invalidateCapabilitySchema(capability, in.Schema)
		refreshed, negErr := d.negotiate(ctx, capability, arguments)
		if negErr != nil {
			return contract.Operation{}, false, authority, negErr
		}
		if refreshed != in.Schema {
			in.Schema = refreshed
			if persistErr := d.persist(in); persistErr != nil {
				return contract.Operation{}, false, authority, persistErr
			}
			op, accepted, err = d.send(ctx, in)
		}
	}
	var refused *daemonRefusal
	if err == nil || errors.As(err, &refused) {
		// The daemon answered: the file has done its work.
		d.forget(key)
	}
	if err == nil {
		op = d.client.settled(ctx, op)
	}
	return op, accepted, authority, err
}

func isSchemaMismatchRefusal(err error) bool {
	var refused *daemonRefusal
	if !errors.As(err, &refused) {
		return false
	}
	if refused.detail.Code == contract.ErrorCodeStaleGeneration &&
		refused.reason() == "SW_PRECONDITION_GENERATION" &&
		refused.detail.Generation != nil &&
		refused.detail.Generation.Subject == string(kernel.SubjectSchemaIn) {
		return true
	}
	switch refused.reason() {
	case "SW_SCHEMA_MISMATCH", "SW_SCHEMA_VALIDATION_FAILED":
		return true
	}
	return false
}

// send sends the persisted Intent, and retries a request that did not reach the daemon by
// key at the same authority.
func (d daemonAccess) send(ctx context.Context, in contract.Intent) (contract.Operation, bool, error) {
	lost := time.Time{}
	for {
		op, accepted, err := d.client.submit(ctx, in)
		var refused *daemonRefusal
		switch {
		case err == nil:
			return op, accepted, nil
		case errors.As(err, &refused):
			return contract.Operation{}, false, refused.asCLIError()
		case !d.client.retryable(err):
			return contract.Operation{}, false, err
		}
		if lost.IsZero() {
			lost = time.Now()
		}
		if time.Since(lost) > d.client.retry {
			return contract.Operation{}, false, err
		}
		select {
		case <-ctx.Done():
			return contract.Operation{}, false, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		now, err := d.client.freshAuthority(ctx)
		if err != nil {
			continue
		}
		if now != in.Authority {
			return contract.Operation{}, false, errReconciliationRequired("the Intent "+in.Key, in.Authority, now)
		}
		op, found, err := d.client.lookup(ctx, in.Key)
		if err == nil && found {
			return op, false, nil
		}
	}
}

// negotiate is the input schema digest the daemon's registry View names for capability,
// once its schema document is checked against the arguments.
func (d daemonAccess) negotiate(ctx context.Context, capability string, arguments map[string]any) (string, error) {
	return d.negotiateAttempt(ctx, capability, arguments, true)
}

func (d daemonAccess) negotiateAttempt(ctx context.Context, capability string, arguments map[string]any, allowRefresh bool) (string, error) {
	digest, fromCache, err := d.client.schemaInSource(ctx, capability)
	if err != nil {
		return "", refusedAt(err)
	}
	document, verified, err := d.client.schemaVerified(ctx, digest)
	if err != nil {
		if allowRefresh {
			d.client.invalidateCapabilitySchema(capability, digest)
			return d.negotiateAttempt(ctx, capability, arguments, false)
		}
		return "", refusedAt(err)
	}
	if err := checkSchemaWithDigestState(document, digest, arguments, verified); err != nil {
		if allowRefresh && fromCache {
			d.client.invalidateCapabilitySchema(capability, digest)
			return d.negotiateAttempt(ctx, capability, arguments, false)
		}
		var missing missingRequiredArgsError
		if errors.As(err, &missing) {
			flags := make([]string, 0, len(missing.missing))
			for _, name := range missing.missing {
				flags = append(flags, "--"+strings.ReplaceAll(name, "_", "-"))
			}
			return "", clierror.New("SW_ARGUMENTS_INVALID", capability+": "+err.Error()).
				WithHint(fmt.Sprintf("Pass the required argument(s) (%s) or supply them via --input JSON; run with --help to see all options.", strings.Join(flags, ", ")))
		}
		return "", clierror.New("SW_SCHEMA_MISMATCH", capability+": "+err.Error()).
			WithHint("This sw and the running swd disagree about the capability; install matching builds with `sw daemon install`.")
	}
	return digest, nil
}

type missingRequiredArgsError struct {
	missing []string
}

func (e missingRequiredArgsError) Error() string {
	return fmt.Sprintf("the input schema requires %s", strings.Join(e.missing, ", "))
}

// checkSchema checks a schema document against its digest and the arguments: every
// argument is a declared property and every required member is present.
func checkSchema(document contract.SchemaDocument, digest string, arguments map[string]any) error {
	return checkSchemaWithDigestState(document, digest, arguments, false)
}

func checkSchemaWithDigestState(document contract.SchemaDocument, digest string, arguments map[string]any, digestVerified bool) error {
	if !digestVerified {
		sum, err := kernel.DigestOf(document.Schema)
		if err != nil {
			return err
		}
		if document.Digest != digest || string(sum) != digest {
			return fmt.Errorf("the schema document served for %s is not that document", digest)
		}
	}
	properties, _ := document.Schema["properties"].(map[string]any)
	for name := range arguments {
		if _, ok := properties[name]; !ok {
			return fmt.Errorf("the input schema declares no %s", name)
		}
	}
	required, _ := document.Schema["required"].([]any)
	var missing []string
	for _, member := range required {
		name, _ := member.(string)
		if name == "" {
			continue
		}
		if _, ok := arguments[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return missingRequiredArgsError{missing: missing}
	}
	return nil
}

// refusedAt converts a daemon refusal to forge's error, leaving any other error as it is.
func refusedAt(err error) error {
	var refused *daemonRefusal
	var typed *clierror.Error
	if errors.As(err, &refused) && !errors.As(err, &typed) {
		return refused.asCLIError()
	}
	return err
}
