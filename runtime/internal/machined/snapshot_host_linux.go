package machined

import (
	"errors"
)

var errSnapshotUnacknowledged = errors.New("unacknowledged snapshot files retained; retry with a new capture attempt")
