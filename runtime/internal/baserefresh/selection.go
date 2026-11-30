package baserefresh

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// Selection reads effective host policy each time. The runtime publication
// always takes precedence over the imported fallback list.
type Selection struct {
	Home           string
	ExplicitConfig string
}

func (s Selection) configuration() (config.Resolved, error) {
	return config.Resolve(config.Options{HomeDir: s.Home, ExplicitPath: s.ExplicitConfig})
}

func selectedGeneration(ctx context.Context, client *machined.Client, cfg config.Config) (string, string, error) {
	head, err := client.ApplicationBase(ctx)
	if err != nil {
		return "", "", err
	}
	if head.Publication != nil {
		candidates, err := client.BaseGenerations(ctx)
		if err != nil {
			return "", "", err
		}
		for _, c := range candidates {
			if c.ID == head.Publication.Request.CandidateID {
				return c.DiskGenerationID, "public", nil
			}
		}
		return "", "public", errors.New("selected publication has no retained complete generation")
	}
	if len(cfg.Firecracker.ImportedBaseGenerations) == 0 {
		return "", "", errors.New("no selected base; prepare data explicitly with --refresh-db")
	}
	return cfg.Firecracker.ImportedBaseGenerations[0], "imported", nil
}

func (s Selection) Status(ctx context.Context, check bool) (Summary, error) {
	resolved, err := s.configuration()
	if err != nil {
		return Summary{}, err
	}
	cfg := resolved.Config
	client := machined.NewClient(cfg.Firecracker.Socket)
	defer client.Close()
	generation, kind, err := selectedGeneration(ctx, client, cfg)
	if err != nil {
		return Summary{}, err
	}
	expiry, err := cfg.Firecracker.Base.FreshnessDuration()
	if err != nil {
		return Summary{}, err
	}
	if check {
		value, err := CheckRemotes(ctx, s.Home, generation, kind, cfg.GitLab.SSHBaseURL, expiry)
		if err == nil {
			return s.Status(ctx, false)
		}
		return s.withOperation(value), err
	}
	value, err := ReadSummary(s.Home, generation, kind, expiry)
	value.Generations, value.GenerationsError = selectedLiveness(ctx, client, cfg.Firecracker.ImportedBaseGenerations)
	return s.withOperation(value), err
}

// selectedLiveness asks the runtime whether the selected generations can still
// be cloned. An unavailable read is reported beside the cached evidence.
func selectedLiveness(ctx context.Context, client *machined.Client, configured []string) ([]machined.GenerationLiveness, string) {
	items, err := client.GenerationLiveness(ctx)
	if err != nil {
		return nil, err.Error()
	}
	return machined.SelectedGenerations(items, configured), ""
}

func (s Selection) withOperation(summary Summary) Summary {
	root, err := privateRoot(metadataPath(s.Home, ""))
	if errors.Is(err, os.ErrNotExist) || err != nil {
		return summary
	}
	w := &workspace{root: root, path: metadataPath(s.Home, "")}
	defer w.close()
	found, err := w.load()
	if err != nil || !found {
		return summary
	}
	summary.OperationID, summary.RefreshOutcome = w.intent.ID, "retained"
	if w.progress.Done["publish"] {
		summary.RefreshOutcome = "completed"
		if w.progress.Seed != nil && w.progress.Seed.Unchanged {
			summary.RefreshOutcome = "unchanged"
		}
	}
	return summary
}

func (s Selection) History(ctx context.Context) ([]Summary, error) {
	resolved, err := s.configuration()
	if err != nil {
		return nil, err
	}
	expiry, err := resolved.Config.Firecracker.Base.FreshnessDuration()
	if err != nil {
		return nil, err
	}
	var history []Summary
	for _, id := range resolved.Config.Firecracker.ImportedBaseGenerations {
		if err := ctx.Err(); err != nil {
			return history, err
		}
		summary, err := ReadSummary(s.Home, id, "imported", expiry)
		if err != nil {
			return history, err
		}
		history = append(history, summary)
	}
	return history, nil
}

func (s Selection) persistentConfiguration() (config.Config, error) {
	resolved, err := s.configuration()
	if err != nil {
		return config.Config{}, err
	}
	source := resolved.Sources["firecracker.imported_base_generations"]
	if source.Kind != config.SourceFile || source.Location != config.GlobalPath(s.Home) {
		return config.Config{}, errors.New("base selection must come from the global host file; environment and explicit-file overrides cannot be promoted")
	}
	return resolved.Config, nil
}

// Promote compares the effective source before and after the comment-preserving
// config edit. A newly published public head cannot be reported as this result.
func (s Selection) Promote(ctx context.Context, expected, next string) error {
	cfg, err := s.persistentConfiguration()
	if err != nil {
		return err
	}
	client := machined.NewClient(cfg.Firecracker.Socket)
	defer client.Close()
	current, kind, err := selectedGeneration(ctx, client, cfg)
	if err != nil {
		return err
	}
	if kind != "imported" || current != expected && current != next {
		return errors.New("effective base source changed; candidate retained without promotion")
	}
	if current != next {
		if err := config.SelectImportedBase(config.GlobalPath(s.Home), expected, next); err != nil {
			return err
		}
	}
	resolved, err := s.configuration()
	if err != nil {
		return err
	}
	actual, kind, err := selectedGeneration(ctx, client, resolved.Config)
	if err != nil || kind != "imported" || actual != next {
		return errors.Join(errors.New("effective selected base differs from candidate; inspect selection before retrying"), err)
	}
	return nil
}

func (s Selection) Rollback(ctx context.Context, generation string) (Summary, error) {
	w, err := openWorkspace(metadataPath(s.Home, ""))
	if err != nil {
		return Summary{}, err
	}
	defer w.close()
	cfg, err := s.persistentConfiguration()
	if err != nil {
		return Summary{}, err
	}
	if !slices.Contains(cfg.Firecracker.ImportedBaseGenerations, generation) {
		return Summary{}, errors.New("rollback requires an already admitted generation")
	}
	client := machined.NewClient(cfg.Firecracker.Socket)
	defer client.Close()
	generations, err := client.DiskGenerations(ctx)
	if err != nil {
		return Summary{}, err
	}
	for _, g := range generations {
		if g.ID == generation && g.Stage == "ready" && g.SuspensionID == "" && g.SealID == "" && g.Machine.Spec.GenerationID == "" && (g.Machine.Spec.Purpose == "" || g.Machine.Spec.Purpose == machined.GenerationClonePurpose) {
			if err := s.Promote(ctx, cfg.Firecracker.ImportedBaseGenerations[0], generation); err != nil {
				return Summary{}, err
			}
			return s.Status(ctx, false)
		}
	}
	return Summary{}, errors.New("rollback generation is unavailable or not an imported complete capture")
}
