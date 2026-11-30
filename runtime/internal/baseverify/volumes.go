package baseverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const CompleteVolumePolicy = "complete-volumes-v1"

type VolumeProof struct {
	VolumeID     string `json:"volume_id" yaml:"volume_id"`
	VolumeGUID   string `json:"volume_guid" yaml:"volume_guid"`
	Key          string `json:"key" yaml:"key"`
	UUID         string `json:"uuid" yaml:"uuid"`
	MarkerSHA256 string `json:"marker_sha256" yaml:"marker_sha256"`
}

// VolumeMarker is the fixed write challenge for one logical filesystem.
// Native serials remain in the current boot binding, not the cold payload.
type VolumeMarker struct {
	Payload []byte
	Proof   VolumeProof
}

func (p ProbeSpec) VolumeMarkers(e Envelope) ([]VolumeMarker, error) {
	if p.Validate(e) != nil {
		return nil, ErrInspection
	}
	if p.VolumePolicy == "" {
		return nil, nil
	}
	challenge, err := json.Marshal(p.Challenge)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(challenge)
	challengeSHA := hex.EncodeToString(sum[:])
	var markers []VolumeMarker
	for _, v := range e.Binding.Storage.Volumes {
		payload, err := json.Marshal(struct {
			Schema          int    `json:"schema"`
			ChallengeSHA256 string `json:"challenge_sha256"`
			WriteStepID     string `json:"write_step_id"`
			MachineID       string `json:"machine_id"`
			LayoutID        string `json:"layout_id"`
			LayoutSHA256    string `json:"layout_sha256"`
			VolumeID        string `json:"volume_id"`
			VolumeGUID      string `json:"volume_guid"`
			Key             string `json:"key"`
			Bytes           int64  `json:"bytes"`
			UUID            string `json:"uuid"`
			Target          string `json:"target"`
		}{1, challengeSHA, p.WriteStepID, e.Binding.Current.MachineID, e.Binding.Storage.LayoutID, e.Binding.Storage.LayoutSHA256, v.ID, v.GUID, v.Key, v.Bytes, v.UUID, v.Target})
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(payload)
		markers = append(markers, VolumeMarker{Payload: payload, Proof: VolumeProof{VolumeID: v.ID, VolumeGUID: v.GUID, Key: v.Key, UUID: v.UUID, MarkerSHA256: hex.EncodeToString(digest[:])}})
	}
	return markers, nil
}
