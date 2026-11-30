package baserefresh

import "github.com/fairly-certain/somewhere/runtime/internal/backend"

// BaseSummary is the optional cached inventory view. Detailed repository
// observations remain on the explicit base status surface.
type BaseSummary = backend.BaseSummary

func (s Summary) Compact() BaseSummary {
	result := BaseSummary{GenerationID: s.GenerationID, SourceKind: s.SourceKind, State: s.State, ExpiresAt: s.ExpiresAt}
	result.OperationID, result.RefreshOutcome = s.OperationID, s.RefreshOutcome
	if m := s.Manifest; m != nil {
		result.Parent, result.RefreshedAt, result.RepositoryCount, result.SwVersion = m.Parent, &m.RefreshedAt, len(m.Repositories), m.SwVersion
		result.DatabasePolicy, result.DataLoadedAt, result.DataCapturedAt = m.Database.Policy, m.Database.LoadedAt, &m.Database.CapturedAt
	}
	if o := s.Observation; o != nil {
		result.LastSuccessfulCheck = o.LastSuccessfulAt
		result.Changed, result.Unavailable, result.CheckedAt = o.Changed, o.Unavailable, &o.CheckedAt
	}
	return result
}
