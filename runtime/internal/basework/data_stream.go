package basework

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// DataMessage carries only public state over the dedicated live connection.
// Credential bytes travel in the opposite direction after a ready message.
type DataMessage struct {
	Kind         string          `json:"kind"`
	DataID       string          `json:"data_id"`
	InputsSHA256 string          `json:"inputs_sha256"`
	GuestBootID  string          `json:"guest_boot_id,omitempty"`
	Phase        string          `json:"phase,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
}

func (m DataMessage) Validate() error {
	if !idPattern.MatchString(m.DataID) || !digestPattern.MatchString(m.InputsSHA256) {
		return ErrWork
	}
	switch m.Kind {
	case "ready":
		if !bootPattern.MatchString(m.GuestBootID) || m.Phase != "" || len(m.Payload) != 0 {
			return ErrWork
		}
	case "phase":
		if !bootPattern.MatchString(m.GuestBootID) || !ValidDataPhase(m.Phase) || len(m.Payload) != 0 {
			return ErrWork
		}
	case "complete":
		if !bootPattern.MatchString(m.GuestBootID) || m.Phase != "" || len(m.Payload) == 0 {
			return ErrWork
		}
	case "failure":
		if m.GuestBootID != "" || m.Phase != "" || len(m.Payload) != 0 {
			return ErrWork
		}
	default:
		return ErrWork
	}
	return nil
}

func WriteDataMessage(output io.Writer, message DataMessage) error {
	if err := message.Validate(); err != nil {
		return err
	}
	return writeDataDocument(output, message, MaxMetadataBytes)
}

func writeDataDocument(output io.Writer, value any, limit int) error {
	raw, err := json.Marshal(value)
	if err != nil || limit > 2*MaxMetadataBytes || len(raw) > limit {
		return ErrWork
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(min(len(raw), 2*MaxMetadataBytes)))
	_, err = io.Copy(output, io.MultiReader(bytes.NewReader(length[:]), bytes.NewReader(raw)))
	return err
}

func ReadDataMessage(input io.Reader) (DataMessage, error) {
	var message DataMessage
	if err := readDataDocument(input, &message, MaxMetadataBytes); err != nil {
		return message, err
	}
	return message, message.Validate()
}

func readDataDocument(input io.Reader, value any, limit uint32) error {
	var length [4]byte
	if _, err := io.ReadFull(input, length[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(length[:])
	if size == 0 || size > limit {
		return ErrWork
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(input, raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return ErrWork
	}
	return nil
}

func WriteDataEnvelope(output io.Writer, envelope DataEnvelope) error {
	if err := envelope.Validate(); err != nil {
		return err
	}
	return writeDataDocument(output, envelope, 2*MaxMetadataBytes)
}

func ReadDataEnvelope(input io.Reader) (DataEnvelope, error) {
	var envelope DataEnvelope
	if err := readDataDocument(input, &envelope, 2*MaxMetadataBytes); err != nil {
		return envelope, err
	}
	return envelope, envelope.Validate()
}

func WriteDataCredential(output io.Writer, value string) error {
	if len(value) == 0 || len(value) > 4096 || strings.ContainsRune(value, 0) {
		return ErrWork
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(min(len(value), 4096)))
	_, err := io.Copy(output, io.MultiReader(bytes.NewReader(length[:]), strings.NewReader(value)))
	return err
}

func ReadDataCredential(input io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(input, 4101))
	defer clear(raw)
	if err != nil || len(raw) < 5 || len(raw) > 4100 || int(binary.BigEndian.Uint32(raw[:4])) != len(raw)-4 || bytes.ContainsRune(raw[4:], 0) {
		return "", ErrWork
	}
	return string(raw[4:]), nil
}
