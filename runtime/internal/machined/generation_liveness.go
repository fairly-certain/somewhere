package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

const generationLivenessCapability = "disk-generation-liveness"

// GenerationLiveness says whether a disk generation can still be cloned: it
// is ready, not retired, and every source volume and snapshot GUID it recorded
// still exists in the owned pool. It is a passive observation, not a repair.
type GenerationLiveness struct {
	GenerationID  string             `json:"generation_id" yaml:"generation_id"`
	MachineID     string             `json:"machine_id,omitempty" yaml:"machine_id,omitempty"`
	Stage         string             `json:"stage" yaml:"stage"`
	Retirement    string             `json:"retirement,omitempty" yaml:"retirement,omitempty"`
	PublicationID string             `json:"publication_id,omitempty" yaml:"publication_id,omitempty"`
	Live          bool               `json:"live" yaml:"live"`
	Missing       []GenerationObject `json:"missing,omitempty" yaml:"missing,omitempty"`
}

// GenerationObject is one recorded volume or snapshot that the pool lacks.
type GenerationObject struct {
	Role string `json:"role" yaml:"role"`
	ID   string `json:"id" yaml:"id"`
	GUID string `json:"guid" yaml:"guid"`
}

// generationUnknown is the stage of a configured ID the runtime has no record of.
const generationUnknown = "unknown"

// Problem says why a generation cannot be cloned, or "" when it is live.
func (g GenerationLiveness) Problem() string {
	switch {
	case g.Live:
		return ""
	case g.Stage == generationUnknown:
		return "generation " + g.GenerationID + " is unknown to the runtime"
	case g.Retirement != "":
		return "generation " + g.GenerationID + " is retired (retirement " + g.Retirement + ")"
	case g.Stage != "ready":
		return "generation " + g.GenerationID + " is " + g.Stage + ", not ready"
	case len(g.Missing) > 0:
		parts := make([]string, 0, len(g.Missing))
		for _, o := range g.Missing {
			parts = append(parts, o.Role+" "+o.ID+" (GUID "+o.GUID+")")
		}
		return "generation " + g.GenerationID + " has lost its storage: missing " + strings.Join(parts, ", ")
	default:
		return "generation " + g.GenerationID + " is not live"
	}
}

// SelectedGenerations returns the liveness of the published base's source,
// if any, then of each configured imported generation, in order. A configured
// ID the runtime does not know gets an "unknown" entry rather than vanishing.
func SelectedGenerations(items []GenerationLiveness, configured []string) []GenerationLiveness {
	var selected []GenerationLiveness
	for _, g := range items {
		if g.PublicationID != "" {
			selected = append(selected, g)
		}
	}
	for _, id := range configured {
		index := slices.IndexFunc(items, func(g GenerationLiveness) bool { return g.GenerationID == id })
		if index < 0 {
			selected = append(selected, GenerationLiveness{GenerationID: id, Stage: generationUnknown})
			continue
		}
		if items[index].PublicationID == "" {
			selected = append(selected, items[index])
		}
	}
	return selected
}

func validateGenerationLiveness(g GenerationLiveness) error {
	if !importIDPattern.MatchString(g.GenerationID) || !importIDPattern.MatchString(g.MachineID) || g.Stage != "planned" && g.Stage != "ready" || g.PublicationID != "" && !importIDPattern.MatchString(g.PublicationID) {
		return fmt.Errorf("runtime returned an invalid liveness record for %q", g.GenerationID)
	}
	if g.Live != (g.Stage == "ready" && g.Retirement == "" && len(g.Missing) == 0) {
		return fmt.Errorf("runtime liveness for %s contradicts its own evidence", g.GenerationID)
	}
	for _, o := range g.Missing {
		if o.Role != "volume" && o.Role != "snapshot" || !importIDPattern.MatchString(o.ID) {
			return fmt.Errorf("runtime liveness for %s names an invalid object", g.GenerationID)
		}
	}
	return nil
}

func (c *Client) requireGenerationLiveness(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, generationLivenessCapability) {
		return errors.New("install a runtime supporting disk-generation liveness")
	}
	return nil
}

// GenerationLiveness reads every disk generation's liveness without effects.
func (c *Client) GenerationLiveness(ctx context.Context) ([]GenerationLiveness, error) {
	if err := c.requireGenerationLiveness(ctx); err != nil {
		return nil, err
	}
	var items []GenerationLiveness
	if err := c.request(ctx, http.MethodGet, "/v1/disk-generation-liveness", nil, &items); err != nil {
		return nil, err
	}
	for _, g := range items {
		if err := validateGenerationLiveness(g); err != nil {
			return nil, err
		}
	}
	return items, nil
}
