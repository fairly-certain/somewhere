package fleetview

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// SnapshotRevision returns a deterministic 16-hex-character content fingerprint of s,
// ignoring volatile collection timestamps (GeneratedAt, Host.CollectedAt, Host.Elapsed,
// Host.Resources.Runtime.ObservedAt, Machine.Resources.ObservedAt) and the Revision field
// itself. Equal fleet content produces an equal revision.
func SnapshotRevision(s Snapshot) string {
	normalized := s
	normalized.GeneratedAt = time.Time{}
	normalized.Revision = ""
	if len(s.Hosts) > 0 {
		hosts := make([]Host, len(s.Hosts))
		copy(hosts, s.Hosts)
		for i := range hosts {
			hosts[i].CollectedAt = time.Time{}
			hosts[i].Elapsed = ""
			if hosts[i].Resources != nil && hosts[i].Resources.Runtime != nil && !hosts[i].Resources.Runtime.ObservedAt.IsZero() {
				resCopy := *hosts[i].Resources
				rtCopy := *resCopy.Runtime
				rtCopy.ObservedAt = time.Time{}
				resCopy.Runtime = &rtCopy
				hosts[i].Resources = &resCopy
			}
			if len(hosts[i].Machines) > 0 {
				var machinesCopy []Machine
				for j := range hosts[i].Machines {
					if hosts[i].Machines[j].Resources != nil && !hosts[i].Machines[j].Resources.ObservedAt.IsZero() {
						if machinesCopy == nil {
							machinesCopy = make([]Machine, len(hosts[i].Machines))
							copy(machinesCopy, hosts[i].Machines)
						}
						mrCopy := *machinesCopy[j].Resources
						mrCopy.ObservedAt = time.Time{}
						machinesCopy[j].Resources = &mrCopy
					}
				}
				if machinesCopy != nil {
					hosts[i].Machines = machinesCopy
				}
			}
		}
		normalized.Hosts = hosts
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(normalized)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:8])
}

// FragmentETag builds a weak quoted HTTP ETag (RFC 9110 §8.8.1) for /fragment/fleet
// covering the semantic snapshot revision, transient render flags (loading, refreshing,
// error, demo, actions), and an optional coarse time bucket (when relative "synced Xm ago"
// labels are rendered so they advance cleanly without breaking 304s within the bucket).
func FragmentETag(revision string, refreshing, loading, demo, actions bool, errText string, timeBucket uint64) string {
	var bucketBytes [8]byte
	binary.LittleEndian.PutUint64(bucketBytes[:], timeBucket)
	var sum [sha256.Size]byte
	if len(revision)+14+len(errText) <= 64 {
		var buf [64]byte
		n := copy(buf[:], revision)
		buf[n] = 0
		buf[n+1] = boolByte(refreshing)
		buf[n+2] = boolByte(loading)
		buf[n+3] = boolByte(demo)
		buf[n+4] = boolByte(actions)
		buf[n+5] = 0
		n += 6
		n += copy(buf[n:], bucketBytes[:])
		n += copy(buf[n:], errText)
		sum = sha256.Sum256(buf[:n])
	} else {
		h := sha256.New()
		_, _ = h.Write([]byte(revision))
		_, _ = h.Write([]byte{0, boolByte(refreshing), boolByte(loading), boolByte(demo), boolByte(actions), 0})
		_, _ = h.Write(bucketBytes[:])
		_, _ = h.Write([]byte(errText))
		h.Sum(sum[:0])
	}
	var quoted [20]byte
	quoted[0] = 'W'
	quoted[1] = '/'
	quoted[2] = '"'
	hex.Encode(quoted[3:19], sum[:8])
	quoted[19] = '"'
	return string(quoted[:])
}

func snapshotHasRelativeVerifiedAt(s Snapshot) bool {
	for i := range s.Hosts {
		for j := range s.Hosts[i].Machines {
			if s.Hosts[i].Machines[j].ForgeVerifiedAt != "" {
				return true
			}
		}
	}
	return false
}

// APIETag returns a weak quoted HTTP ETag (RFC 9110 §8.8.1) for a semantic snapshot revision.
func APIETag(revision string) string {
	if revision == "" {
		return ""
	}
	return `W/"` + revision + `"`
}

// ETagMatches reports whether any RFC 9110 §13.1.2 If-None-Match header value matches etag
// using weak comparison. It parses quoted entity-tags properly so commas inside opaque tags
// (e.g. `"x,*,y"`) are not mistaken for delimiters or wildcards, with zero heap allocations.
func ETagMatches(headerValues []string, etag string) bool {
	if len(headerValues) == 0 || etag == "" {
		return false
	}
	target := stripWeakPrefix(strings.TrimSpace(etag))
	if !isQuotedETag(target) {
		return false
	}
	for _, raw := range headerValues {
		if matchETagHeaderLine(raw, target) {
			return true
		}
	}
	return false
}

func matchETagHeaderLine(raw, target string) bool {
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == ',') {
			i++
		}
		if i >= n {
			break
		}
		if raw[i] == '*' {
			j := i + 1
			for j < n && (raw[j] == ' ' || raw[j] == '\t') {
				j++
			}
			if j == n || raw[j] == ',' {
				return true
			}
			// Malformed token starting with '*'; skip to next comma.
			for i < n && raw[i] != ',' {
				i++
			}
			continue
		}
		// Optional weak prefix W/
		if i+2 < n && raw[i] == 'W' && raw[i+1] == '/' {
			i += 2
		}
		if i >= n || raw[i] != '"' {
			// Malformed unquoted token; skip to next comma.
			for i < n && raw[i] != ',' {
				i++
			}
			continue
		}
		start := i
		i++ // consume opening quote
		for i < n && raw[i] != '"' {
			i++
		}
		if i >= n {
			break // unterminated quote
		}
		i++ // consume closing quote
		token := raw[start:i]
		// Ensure only optional whitespace precedes comma or end-of-line.
		j := i
		for j < n && (raw[j] == ' ' || raw[j] == '\t') {
			j++
		}
		if (j == n || raw[j] == ',') && token == target {
			return true
		}
		i = j
	}
	return false
}

func isQuotedETag(tag string) bool {
	return len(tag) >= 2 && tag[0] == '"' && tag[len(tag)-1] == '"'
}

func stripWeakPrefix(tag string) string {
	return strings.TrimPrefix(tag, "W/")
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
