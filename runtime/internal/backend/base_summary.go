package backend

import "github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"

// BaseSummary is the optional cached base-freshness view carried on machine and
// fleet snapshots. Detailed repository observations remain on the explicit base
// status surface.
type BaseSummary = guestinfo.BaseSummary
