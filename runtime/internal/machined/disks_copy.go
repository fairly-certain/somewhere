package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// Copy and readback use the same checked descriptor. Padding is zeroed without
// extending a device. Never mount or parse the guest filesystem on the host.
func copyImageVolume(ctx context.Context, input io.Reader, output *os.File, source runtimeimage.File, capacity int64) error {
	if source.Bytes <= 0 || source.Bytes > 8<<30 || capacity < source.Bytes || capacity > 8<<30 || !artifactDigestPattern.MatchString(source.SHA256) {
		return errors.New("invalid image copy geometry or identity")
	}
	buffer := make([]byte, 256<<10)
	hash := sha256.New()
	var offset int64
	for offset < source.Bytes {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(int64(len(buffer)), source.Bytes-offset)
		count, err := io.ReadFull(input, buffer[:size])
		if err != nil {
			return err
		}
		if _, err := hash.Write(buffer[:count]); err != nil {
			return err
		}
		written, err := output.WriteAt(buffer[:count], offset)
		if err != nil {
			return err
		}
		if written != count {
			return io.ErrShortWrite
		}
		offset += int64(count)
	}
	var extra [1]byte
	if count, err := input.Read(extra[:]); count != 0 || !errors.Is(err, io.EOF) {
		return errors.New("image grew beyond its approved size")
	}
	if hex.EncodeToString(hash.Sum(nil)) != source.SHA256 {
		return errors.New("image source SHA-256 changed during copy")
	}
	clear(buffer)
	for offset < capacity {
		if err := ctx.Err(); err != nil {
			return err
		}
		count := min(int64(len(buffer)), capacity-offset)
		written, err := output.WriteAt(buffer[:count], offset)
		if err != nil {
			return err
		}
		if int64(written) != count {
			return io.ErrShortWrite
		}
		offset += count
	}
	if err := output.Sync(); err != nil {
		return err
	}
	hash.Reset()
	offset = 0
	for offset < source.Bytes {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(int64(len(buffer)), source.Bytes-offset)
		count, err := output.ReadAt(buffer[:size], offset)
		if err != nil {
			return err
		}
		if int64(count) != size {
			return io.ErrUnexpectedEOF
		}
		if _, err := hash.Write(buffer[:count]); err != nil {
			return err
		}
		offset += int64(count)
	}
	if hex.EncodeToString(hash.Sum(nil)) != source.SHA256 {
		return errors.New("copied image readback SHA-256 differs")
	}
	for offset < capacity {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(int64(len(buffer)), capacity-offset)
		count, err := output.ReadAt(buffer[:size], offset)
		if err != nil {
			return err
		}
		if int64(count) != size {
			return io.ErrUnexpectedEOF
		}
		for _, value := range buffer[:count] {
			if value != 0 {
				return errors.New("image padding readback is not zero")
			}
		}
		offset += int64(count)
	}
	return nil
}
