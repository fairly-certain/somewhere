package runtimebackup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"math"
	"reflect"
)

const frameHeaderBytes = 51
const frameRaw = 1
const frameGzip = 2
const frameZero = 3
const frameSeal = 255

var zeroChunk [ChunkBytes]byte

func digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func writeAll(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
func header(m Manifest) ([]byte, error) {
	raw, err := manifestBytes(m)
	if err != nil {
		return nil, err
	}
	out := append([]byte(magic), make([]byte, 4)...)
	if err := setLength(out[len(magic):], len(raw)); err != nil {
		return nil, err
	}
	return append(out, raw...), nil
}
func readHeader(r io.Reader) (Manifest, []byte, error) {
	var m Manifest
	prefix := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return m, nil, err
	}
	if string(prefix[:len(magic)]) != magic {
		return m, nil, ErrArchive
	}
	count := binary.BigEndian.Uint32(prefix[len(magic):])
	if count == 0 || count > maxManifestBytes {
		return m, nil, ErrArchive
	}
	raw := make([]byte, int(count))
	if _, err := io.ReadFull(r, raw); err != nil {
		return m, nil, err
	}
	if decode(raw, &m) != nil {
		return m, nil, ErrArchive
	}
	canonical, err := manifestBytes(m)
	if err != nil || !bytes.Equal(canonical, raw) {
		return m, nil, ErrArchive
	}
	return m, append(prefix, raw...), nil
}
func encodeFrame(index int, offset int64, data []byte) ([]byte, error) {
	if index < 0 || index > 130 {
		return nil, ErrArchive
	}
	if offset < 0 {
		return nil, ErrArchive
	}
	if len(data) < 1 || len(data) > ChunkBytes {
		return nil, ErrArchive
	}
	frame := make([]byte, frameHeaderBytes)
	frame[0] = frameRaw
	binary.BigEndian.PutUint16(frame[1:3], uint16(index))
	binary.BigEndian.PutUint64(frame[3:11], uint64(offset))
	if err := setLength(frame[11:15], len(data)); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	copy(frame[19:], sum[:])
	if bytes.Equal(data, zeroChunk[:len(data)]) {
		frame[0] = frameZero
		return frame, nil
	}
	var compressed bytes.Buffer
	w, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	payload := data
	if compressed.Len() < len(data) {
		frame[0] = frameGzip
		payload = compressed.Bytes()
	}
	if err := setLength(frame[15:19], len(payload)); err != nil {
		return nil, err
	}
	return append(frame, payload...), nil
}
func readFrame(r io.Reader, index int, offset int64, size int) ([]byte, []byte, error) {
	if offset < 0 || size < 1 || size > ChunkBytes {
		return nil, nil, ErrArchive
	}
	frame := make([]byte, frameHeaderBytes)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, nil, err
	}
	kind := frame[0]
	stored := int(binary.BigEndian.Uint32(frame[15:19]))
	if (kind != frameRaw && kind != frameGzip && kind != frameZero) || int(binary.BigEndian.Uint16(frame[1:3])) != index || binary.BigEndian.Uint64(frame[3:11]) != uint64(offset) || binary.BigEndian.Uint32(frame[11:15]) != uint32(size) || stored > ChunkBytes+4096 || kind == frameZero && stored != 0 || kind == frameRaw && stored != size || kind == frameGzip && stored < 1 {
		return nil, nil, ErrArchive
	}
	payload := make([]byte, stored)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, nil, err
	}
	data := make([]byte, size)
	switch kind {
	case frameRaw:
		copy(data, payload)
	case frameGzip:
		source := bytes.NewReader(payload)
		z, err := gzip.NewReader(source)
		if err != nil {
			return nil, nil, ErrArchive
		}
		z.Multistream(false)
		_, readErr := io.ReadFull(z, data)
		var extra [1]byte
		n, endErr := z.Read(extra[:])
		closeErr := z.Close()
		if readErr != nil || n != 0 || !errors.Is(endErr, io.EOF) || closeErr != nil || source.Len() != 0 {
			return nil, nil, ErrArchive
		}
	}
	sum := sha256.Sum256(data)
	if !bytes.Equal(sum[:], frame[19:]) {
		return nil, nil, ErrArchive
	}
	return data, append(frame, payload...), nil
}
func encodeSeal(rawHeader []byte, prefix hash.Hash, members []Member) ([]byte, error) {
	s := seal{ManifestSHA256: digest(rawHeader), StreamSHA256: hex.EncodeToString(prefix.Sum(nil)), Members: members}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, ErrArchive
	}
	encoded := make([]byte, 5)
	encoded[0] = frameSeal
	if err := setLength(encoded[1:], len(raw)); err != nil {
		return nil, err
	}
	return append(encoded, raw...), nil
}
func readSeal(r io.Reader, rawHeader []byte, prefix hash.Hash, members []Member) ([]byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	count := binary.BigEndian.Uint32(head[1:])
	if head[0] != frameSeal || count < 1 || count > maxManifestBytes {
		return nil, ErrArchive
	}
	raw := make([]byte, int(count))
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	var s seal
	if decode(raw, &s) != nil {
		return nil, ErrArchive
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, raw) || s.ManifestSHA256 != digest(rawHeader) || s.StreamSHA256 != hex.EncodeToString(prefix.Sum(nil)) || !reflect.DeepEqual(s.Members, members) {
		return nil, ErrArchive
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return nil, ErrArchive
	}
	return append(head, raw...), nil
}

// scan owns bounded decoding, frame ordering, full logical member hashes and
// the seal. Sinks see only individually checked chunks; publication waits for
// the complete archive digest and readback in the filesystem owner.
func scan(ctx context.Context, r io.Reader, sink func(Member, int64, []byte) error) (Receipt, error) {
	m, head, err := readHeader(r)
	if err != nil {
		return Receipt{}, err
	}
	result := Receipt{Manifest: m}
	members, err := m.members()
	if err != nil {
		return result, err
	}
	stream := sha256.New()
	_, _ = stream.Write(head)
	result.ArchiveBytes = int64(len(head))
	for index, member := range members {
		content := sha256.New()
		for offset := int64(0); offset < member.Bytes; {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			size := int(min(int64(ChunkBytes), member.Bytes-offset))
			data, encoded, err := readFrame(r, index, offset, size)
			if err != nil {
				return result, err
			}
			if sink != nil {
				if err := sink(member, offset, data); err != nil {
					return result, err
				}
			}
			_, _ = content.Write(data)
			_, _ = stream.Write(encoded)
			result.ArchiveBytes += int64(len(encoded))
			offset += int64(size)
		}
		member.SHA256 = hex.EncodeToString(content.Sum(nil))
		result.Members = append(result.Members, member)
	}
	encoded, err := readSeal(r, head, stream, result.Members)
	if err != nil {
		return result, err
	}
	_, _ = stream.Write(encoded)
	result.ArchiveBytes += int64(len(encoded))
	result.ArchiveSHA256 = hex.EncodeToString(stream.Sum(nil))
	return result, nil
}

func setLength(destination []byte, length int) error {
	if length < 0 || length > math.MaxUint32 {
		return ErrArchive
	}
	binary.BigEndian.PutUint32(destination, uint32(length))
	return nil
}
