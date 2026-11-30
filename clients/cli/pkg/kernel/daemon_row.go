package kernel

// DaemonRow is the daemon View's row: the daemon's ID, its epoch and build, the protocol
// Generations it speaks and the contract versions it accepts, as its heartbeat writes it.
type DaemonRow struct {
	Daemon   string            `json:"daemon"`
	Epoch    int64             `json:"epoch"`
	Build    string            `json:"build"`
	Protocol map[string]string `json:"protocol"`
	API      APIRange          `json:"api"`
}

// APIRange is the lowest and highest contract version a daemon speaks.
type APIRange struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}
