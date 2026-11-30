package baseseal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

const MaxPayloadBytes = 1 << 20

// Inputs preserves the canonical approval bytes across JSON transports.
// Payload is encoded as base64, rather than compacted as embedded JSON.
type Inputs struct {
	SHA256  string `json:"sha256" yaml:"sha256"`
	Payload []byte `json:"payload" yaml:"payload"`
}

func (i Inputs) Validate() error {
	digest := sha256.Sum256(i.Payload)
	if len(i.Payload) == 0 || len(i.Payload) > MaxPayloadBytes || !digestPattern.MatchString(i.SHA256) || hex.EncodeToString(digest[:]) != i.SHA256 {
		return errors.New("sealing input bytes differ from their bounded approval")
	}
	return nil
}

// Review is emitted only by the pinned metadata owner. It certifies public
// approval binding, never current database state or readiness for capture.
type Review struct {
	LocalVersion     string `json:"local_version" yaml:"local_version"`
	Schema           int    `json:"schema" yaml:"schema"`
	SealingSHA256    string `json:"sealing_sha256" yaml:"sealing_sha256"`
	MachineID        string `json:"machine_id" yaml:"machine_id"`
	RootID           string `json:"root_id" yaml:"root_id"`
	RootGUID         string `json:"root_guid" yaml:"root_guid"`
	GuestUser        string `json:"guest_user" yaml:"guest_user"`
	GuestMachineID   string `json:"guest_machine_id" yaml:"guest_machine_id"`
	KernelRelease    string `json:"kernel_release" yaml:"kernel_release"`
	Platform         string `json:"platform" yaml:"platform"`
	DataPlanSHA256   string `json:"data_plan_sha256" yaml:"data_plan_sha256"`
	DataResultSHA256 string `json:"data_result_sha256" yaml:"data_result_sha256"`
	RoutingSHA256    string `json:"routing_sha256" yaml:"routing_sha256"`
	LocalPort        int    `json:"local_port" yaml:"local_port"`
}

func (r Review) Validate() error {
	guid, err := strconv.ParseUint(r.RootGUID, 10, 64)
	if r.Schema != 1 || !digestPattern.MatchString(r.SealingSHA256) || !idPattern.MatchString(r.MachineID) || !idPattern.MatchString(r.RootID) || err != nil || guid == 0 || strconv.FormatUint(guid, 10) != r.RootGUID || !userPattern.MatchString(r.GuestUser) || r.GuestUser == "root" || !idPattern.MatchString(r.GuestMachineID) || r.KernelRelease == "" || len(r.KernelRelease) > 128 || strings.ContainsAny(r.KernelRelease, "/\\ \t\r\n\x00") || r.Platform != "linux-amd64" && r.Platform != "linux-arm64" || !digestPattern.MatchString(r.DataPlanSHA256) || !digestPattern.MatchString(r.DataResultSHA256) || !digestPattern.MatchString(r.RoutingSHA256) || r.LocalVersion == "" || len(r.LocalVersion) > 256 || r.LocalPort < 1 || r.LocalPort > 65535 {
		return errors.New("invalid pinned application sealing review")
	}
	return nil
}
