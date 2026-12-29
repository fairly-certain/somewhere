package contract

// The local socket's rules (contract/README.md), which every Go client of forged follows:
// every request carries APIHeader set to 1 and no Origin, so a browser page cannot reach the
// socket through a local proxy by accident. A delegated agent run names its delegation in
// DelegationHeader.
const (
	APIHeader        = "X-Sw-API"
	DelegationHeader = "Sw-Delegation"
)
