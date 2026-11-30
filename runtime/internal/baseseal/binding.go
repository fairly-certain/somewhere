// Package baseseal defines the small contract shared by the runtime's sealing
// owner and its fixed guest verifier. It owns no database or machine effects.
package baseseal

import (
	"errors"
	"regexp"
	"time"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var guidPattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

type Binding struct {
	Schema         int    `json:"schema" yaml:"schema"`
	ReservationID  string `json:"reservation_id" yaml:"reservation_id"`
	MachineID      string `json:"machine_id" yaml:"machine_id"`
	RootID         string `json:"root_id" yaml:"root_id"`
	RootGUID       string `json:"root_guid" yaml:"root_guid"`
	GuestBootID    string `json:"guest_boot_id" yaml:"guest_boot_id"`
	GuestUser      string `json:"guest_user" yaml:"guest_user"`
	SealingSHA256  string `json:"sealing_sha256" yaml:"sealing_sha256"`
	VerifierSHA256 string `json:"verifier_sha256" yaml:"verifier_sha256"`
}

func (b Binding) Validate() error {
	if b.Schema != 1 || !idPattern.MatchString(b.ReservationID) || !idPattern.MatchString(b.MachineID) || !idPattern.MatchString(b.RootID) || !guidPattern.MatchString(b.RootGUID) || !bootPattern.MatchString(b.GuestBootID) || !userPattern.MatchString(b.GuestUser) || b.GuestUser == "root" || !digestPattern.MatchString(b.SealingSHA256) || !digestPattern.MatchString(b.VerifierSHA256) {
		return errors.New("invalid application sealing binding")
	}
	return nil
}

// Receipt is a current local observation under a retained workspace lease.
// The root preparation owner must stop PostgreSQL before immutable capture.
type Receipt struct {
	Schema           int       `json:"schema" yaml:"schema"`
	Binding          Binding   `json:"binding" yaml:"binding"`
	DataPlanSHA256   string    `json:"data_plan_sha256" yaml:"data_plan_sha256"`
	DataResultSHA256 string    `json:"data_result_sha256" yaml:"data_result_sha256"`
	RoutingSHA256    string    `json:"routing_sha256,omitempty" yaml:"routing_sha256,omitempty"`
	LocalVersion     string    `json:"local_version" yaml:"local_version"`
	CheckedAt        time.Time `json:"checked_at" yaml:"checked_at"`
}
