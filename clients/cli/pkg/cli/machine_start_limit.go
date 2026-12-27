package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

const defaultStartWait = 5 * time.Minute

// startLimitClock is the time source of the wait for a provider's start limit; tests
// replace it so no test waits on real time.
type startLimitClock struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

var startLimitTime = startLimitClock{now: time.Now, sleep: sleepContext}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// startLimitPause is the wait between tries when the provider names no time to try again.
const startLimitPause = 15 * time.Second

// startLimitSpacing is the time between two creates of a batch once the limit was reached. The
// first one shows whether starts are open again before the others spend a try each on it.
const startLimitSpacing = time.Second

var (
	// A create's own message says which provider action was refused, also when a composite
	// Operation repeats its child's message under its own reason. The second form is what
	// boat bundles built before they used SW_PROVIDER_RATE_LIMITED for a create say.
	startLimitedMessage = regexp.MustCompile(`(?s)SW_PROVIDER_(?:RATE_LIMITED \((?:create|restore)\): (.*)|FAILED \((?:create|restore)\): (.*(?:sandbox starts included in the last|HTTP 429).*))`)
	startsAgainAt       = regexp.MustCompile(`start again at (\d{2}):(\d{2}) UTC`)
	startLongWindow     = regexp.MustCompile(`in the last (?:hour|day|week|month)`)
)

// startLimit is a provider's refusal to start another machine for now.
type startLimit struct {
	// facts is what the provider said, on one line and without any paid way round it.
	facts string
	// again is when the provider said starts work again; zero when it did not.
	again time.Time
	// long marks a window that will not free a start within minutes, with no time named.
	long bool
}

func readStartLimit(err error, now time.Time) (startLimit, bool) {
	if err == nil {
		return startLimit{}, false
	}
	message := err.Error()
	var typed *clierror.Error
	isTypedRateLimit := false
	if errors.As(err, &typed) {
		message = typed.Message
		isTypedRateLimit = typed.Code == "SW_PROVIDER_RATE_LIMITED"
	}
	var rawSaid string
	if match := startLimitedMessage.FindStringSubmatch(message); match != nil {
		rawSaid = match[1] + match[2]
	} else if isTypedRateLimit && !strings.Contains(message, "SW_PROVIDER_RATE_LIMITED (") {
		rawSaid = message
	} else {
		return startLimit{}, false
	}
	// boat lists ways to pay for more starts after the first blank line. Spending money is
	// for the person to raise, so that part is never shown.
	said, _, _ := strings.Cut(rawSaid, "\n\n")
	limit := startLimit{facts: strings.Join(strings.Fields(said), " ")}
	if at := startsAgainAt.FindStringSubmatch(limit.facts); at != nil {
		if clock, parseErr := time.Parse("15:04", at[1]+":"+at[2]); parseErr == nil {
			utc := now.UTC()
			limit.again = time.Date(utc.Year(), utc.Month(), utc.Day(), clock.Hour(), clock.Minute(), 0, 0, time.UTC)
			// A time a little in the past is this minute's; one far back is tomorrow's.
			if limit.again.Before(utc.Add(-time.Hour)) {
				limit.again = limit.again.AddDate(0, 0, 1)
			}
		}
	}
	limit.long = limit.again.IsZero() && startLongWindow.MatchString(limit.facts)
	return limit, true
}

// startPacer holds creates back while the provider refuses to start more machines. One pacer
// serves a whole batch, so its machines share one budget and one wait.
type startPacer struct {
	budget time.Duration
	report io.Writer

	mu       sync.Mutex
	deadline time.Time
	openAt   time.Time
	lastSent time.Time
	told     string
	refused  error
}

func newStartPacer(budget time.Duration, report io.Writer) *startPacer {
	return &startPacer{budget: budget, report: report}
}

// ready waits until a create may be sent. It returns the refusal once the budget is spent.
func (p *startPacer) ready(ctx context.Context) error {
	for {
		p.mu.Lock()
		refused, now := p.refused, startLimitTime.now()
		if refused != nil {
			p.mu.Unlock()
			return refused
		}
		if p.openAt.IsZero() {
			p.mu.Unlock()
			return nil
		}
		slot := p.openAt
		if !p.lastSent.IsZero() {
			if spaced := p.lastSent.Add(startLimitSpacing); spaced.After(slot) {
				slot = spaced
			}
		}
		if now.After(slot) {
			slot = now
		}
		p.lastSent = slot
		wait := slot.Sub(now)
		p.mu.Unlock()
		if wait > 0 {
			_ = startLimitTime.sleep(ctx, wait)
		}
		if ctx.Err() != nil {
			return clierror.New("SW_OPERATION_CANCELLED", "stopped before the machine was created").WithExitCode(exitOperationCancelled)
		}
		p.mu.Lock()
		refused = p.refused
		reopened := p.openAt.After(slot)
		p.mu.Unlock()
		if refused != nil {
			return refused
		}
		if !reopened {
			return nil
		}
	}
}

// succeeded clears sticky pacing once a create finishes without hitting the limit
// after the current backoff window has passed.
func (p *startPacer) succeeded() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.openAt.IsZero() {
		return
	}
	if !startLimitTime.now().Before(p.openAt) {
		p.openAt = time.Time{}
		p.lastSent = time.Time{}
	}
}

// limited reads a create's failure. It returns nil when the create is to be tried again after
// ready, and the error to report otherwise: err itself when it is no start limit.
func (p *startPacer) limited(err error) error {
	now := startLimitTime.now()
	limit, ok := readStartLimit(err, now)
	if !ok {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refused != nil {
		return p.refused
	}
	if p.deadline.IsZero() {
		p.deadline = now.Add(p.budget)
	}
	openAt := now.Add(startLimitPause)
	if limit.again.After(openAt) {
		openAt = limit.again
	}
	if limit.long || openAt.After(p.deadline) {
		p.refused = p.refusal(limit)
		return p.refused
	}
	if openAt.After(p.openAt) {
		p.openAt = openAt
	}
	until := fmt.Sprintf("trying again for up to %s", p.budget)
	if !limit.again.IsZero() {
		until = fmt.Sprintf("trying again at %s UTC", limit.again.Format("15:04"))
	}
	if p.told != until {
		p.told = until
		_, _ = fmt.Fprintf(p.report, "sw: the provider's start limit is reached, %s: %s\n", until, limit.facts)
	}
	return nil
}

func (p *startPacer) refusal(limit startLimit) error {
	hint := "Try again later, or let it wait longer with --start-wait 15m."
	if !limit.again.IsZero() {
		hint = fmt.Sprintf("Try again at %s UTC, or let it wait until then with a longer --start-wait.", limit.again.Format("15:04"))
	} else if limit.long {
		hint = "Try again later."
	}
	return clierror.New("SW_PROVIDER_RATE_LIMITED", fmt.Sprintf("the provider's start limit is reached and --start-wait %s does not reach past it: %s", p.budget, limit.facts)).
		WithHint(hint)
}

// startAttemptKey is the Intent key of a create's nth try. Each try needs a key of its own,
// because an Operation that settled as refused never runs again. The keys follow from the
// first, so the same command run again with the same --key follows the same tries.
func startAttemptKey(key string, attempt int) string {
	if attempt == 1 {
		return key
	}
	return fmt.Sprintf("%s.try%d", key, attempt)
}
