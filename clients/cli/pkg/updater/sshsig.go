package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"golang.org/x/crypto/ssh"
)

const (
	sshSigMagic              = "SSHSIG"
	sshSigVersion            = uint32(1)
	sshSigPEMType            = "SSH SIGNATURE"
	devSignerFingerprintPref = "SHA256:"
	devSignerFingerprintLen  = 43 // 32 raw bytes encoded with unpadded standard base64
	maxDevSigningKeyBytes    = 64 << 10
)

// ParsedSSHSig is a decoded OpenSSH SSHSIG signature envelope.
type ParsedSSHSig struct {
	PublicKey     ssh.PublicKey
	Namespace     string
	Reserved      []byte
	HashAlgorithm string
	Signature     ssh.Signature
}

// ParseSSHSig parses an OpenSSH SSHSIG PEM-armored signature and enforces the expected namespace.
func ParseSSHSig(pemData []byte, expectedNamespace string) (*ParsedSSHSig, error) {
	parsed, err := ParseSSHSigAnyNamespace(pemData)
	if err != nil {
		return nil, err
	}
	if parsed.Namespace != expectedNamespace {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_NAMESPACE", fmt.Sprintf("release signature namespace %q does not match %q", parsed.Namespace, expectedNamespace))
	}
	return parsed, nil
}

// ParseSSHSigAnyNamespace parses an OpenSSH SSHSIG PEM-armored signature without enforcing
// a specific namespace so callers can inspect and dispatch on Namespace explicitly.
func ParseSSHSigAnyNamespace(pemData []byte) (*ParsedSSHSig, error) {
	block, rest := pem.Decode(pemData)
	if block == nil || block.Type != sshSigPEMType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "release signature is not a valid OpenSSH SSHSIG PEM block")
	}
	raw := block.Bytes
	if len(raw) < len(sshSigMagic)+4 || string(raw[:len(sshSigMagic)]) != sshSigMagic {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "release signature has invalid SSHSIG magic header")
	}
	pos := len(sshSigMagic)
	ver := binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	if ver != sshSigVersion {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("unsupported SSHSIG version %d", ver))
	}

	pkBlob, next, err := readSSHString(raw, pos)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "malformed SSHSIG public key").WithCause(err)
	}
	pubKey, err := ssh.ParsePublicKey(pkBlob)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "cannot parse SSHSIG public key").WithCause(err)
	}

	nsBytes, next, err := readSSHString(raw, next)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "malformed SSHSIG namespace").WithCause(err)
	}
	namespace := string(nsBytes)

	reserved, next, err := readSSHString(raw, next)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "malformed SSHSIG reserved field").WithCause(err)
	}

	hashAlgBytes, next, err := readSSHString(raw, next)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "malformed SSHSIG hash algorithm").WithCause(err)
	}
	hashAlg := string(hashAlgBytes)
	if hashAlg != "sha256" && hashAlg != "sha512" {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("unsupported SSHSIG hash algorithm %q", hashAlg))
	}

	sigBlob, next, err := readSSHString(raw, next)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "malformed SSHSIG signature blob").WithCause(err)
	}
	if next != len(raw) {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "unexpected trailing bytes in SSHSIG payload")
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlob, &sig); err != nil {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "cannot decode SSHSIG signature").WithCause(err)
	}

	return &ParsedSSHSig{
		PublicKey:     pubKey,
		Namespace:     namespace,
		Reserved:      reserved,
		HashAlgorithm: hashAlg,
		Signature:     sig,
	}, nil
}

// SignSSHSig signs message with signer under namespace and returns a standard OpenSSH
// SSH SIGNATURE PEM block compatible with ParsedSSHSig.Verify and ssh-keygen -Y verify.
func SignSSHSig(signer ssh.Signer, message []byte, namespace string) ([]byte, error) {
	if signer == nil {
		return nil, clierror.New("SW_UPDATE_SIGN_FAILED", "signing key is required")
	}
	if namespace == "" {
		return nil, clierror.New("SW_UPDATE_SIGN_FAILED", "signature namespace is required")
	}
	const hashAlg = "sha512"
	sum := sha512.Sum512(message)
	signedPayload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  nil,
		HashAlg:   hashAlg,
		Hash:      sum[:],
	}
	signedData := append([]byte(sshSigMagic), ssh.Marshal(signedPayload)...)
	sig, err := signer.Sign(rand.Reader, signedData)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SIGN_FAILED", "failed to sign release manifest").WithCause(err)
	}

	var buf bytes.Buffer
	buf.WriteString(sshSigMagic)
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], sshSigVersion)
	buf.Write(ver[:])
	writeSSHString(&buf, signer.PublicKey().Marshal())
	writeSSHString(&buf, []byte(namespace))
	writeSSHString(&buf, nil)
	writeSSHString(&buf, []byte(hashAlg))
	writeSSHString(&buf, ssh.Marshal(sig))

	return pem.EncodeToMemory(&pem.Block{
		Type:  sshSigPEMType,
		Bytes: buf.Bytes(),
	}), nil
}

// ValidateDevSignerFingerprint enforces exact OpenSSH SHA-256 fingerprint format:
// "SHA256:" followed by 43 unpadded standard base64 characters decoding to exactly 32 bytes.
func ValidateDevSignerFingerprint(fp string) error {
	if !strings.HasPrefix(fp, devSignerFingerprintPref) {
		return clierror.New("SW_UPDATE_TRUST_ROOTS_INVALID", fmt.Sprintf("dev signer fingerprint %q must start with %q", fp, devSignerFingerprintPref))
	}
	encoded := strings.TrimPrefix(fp, devSignerFingerprintPref)
	if len(encoded) != devSignerFingerprintLen {
		return clierror.New("SW_UPDATE_TRUST_ROOTS_INVALID", fmt.Sprintf("dev signer fingerprint %q must contain %d base64 characters after %q", fp, devSignerFingerprintLen, devSignerFingerprintPref))
	}
	for i := 0; i < len(encoded); i++ {
		c := encoded[i]
		isValid := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
		if !isValid {
			return clierror.New("SW_UPDATE_TRUST_ROOTS_INVALID", fmt.Sprintf("dev signer fingerprint %q contains invalid base64 character", fp))
		}
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != sha256.Size {
		return clierror.New("SW_UPDATE_TRUST_ROOTS_INVALID", fmt.Sprintf("dev signer fingerprint %q does not decode to a 32-byte SHA-256 digest", fp)).WithCause(err)
	}
	return nil
}

// LoadOrCreateDevSigningKey loads an Ed25519 OpenSSH private key from path, or creates one
// (0600 private key, 0700 parent dir, 0644 .pub) if missing. It refuses symlinked key files
// and symlinked managed parent directories.
func LoadOrCreateDevSigningKey(path string) (ssh.Signer, string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "" || cleaned == "." {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", "dev signing key path is empty")
	}
	if err := rejectSymlinkKeyPath(cleaned); err != nil {
		return nil, "", err
	}

	f, err := openRegularNoFollow(cleaned)
	if err == nil {
		defer func() { _ = f.Close() }()
		if err := validateExistingDevSigningKeyPerms(cleaned, f); err != nil {
			return nil, "", err
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxDevSigningKeyBytes+1))
		if readErr != nil {
			return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot read dev signing key %s", cleaned)).WithCause(readErr)
		}
		if len(data) > maxDevSigningKeyBytes {
			return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("dev signing key %s exceeds %d bytes", cleaned, maxDevSigningKeyBytes))
		}
		signer, parseErr := ssh.ParsePrivateKey(data)
		if parseErr != nil {
			return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot parse dev signing key %s", cleaned)).WithCause(parseErr)
		}
		if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
			return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("dev signing key %s must be Ed25519 (got %s)", cleaned, signer.PublicKey().Type())).
				WithHint("Generate or specify an Ed25519 key for sw-dev-release signing.")
		}
		return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing dev signing key %s", cleaned)).WithCause(err)
	}

	pubPath := cleaned + ".pub"
	if info, statErr := os.Lstat(pubPath); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing symlinked dev signing public key %s", pubPath))
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot inspect dev signing public key %s", pubPath)).WithCause(statErr)
	}

	parent := filepath.Dir(cleaned)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot create dev signing key directory %s", parent)).WithCause(err)
	}
	if err := rejectSymlinkKeyPath(cleaned); err != nil {
		return nil, "", err
	}
	if err := validateDevSigningKeyDirPerms(parent); err != nil {
		return nil, "", err
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", "cannot generate Ed25519 dev signing key").WithCause(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", "cannot create SSH signer from generated key").WithCause(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "sw-dev-release")
	if err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", "cannot marshal OpenSSH dev signing key").WithCause(err)
	}
	privPEM := pem.EncodeToMemory(block)
	pubLine := ssh.MarshalAuthorizedKey(signer.PublicKey())

	if err := atomicfile.Write(cleaned, privPEM, 0o600, 0o700); err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot write dev signing key %s", cleaned)).WithCause(err)
	}
	if err := atomicfile.Write(pubPath, pubLine, 0o644, 0o700); err != nil {
		return nil, "", clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot write dev signing public key %s", pubPath)).WithCause(err)
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
}

func validateDevSigningKeyDirPerms(parent string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dirInfo, err := os.Lstat(parent)
	if err != nil {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot inspect dev signing key directory %s", parent)).WithCause(err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing invalid dev signing key directory %s", parent))
	}
	if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("dev signing key directory %s has overly permissive mode %04o; expected 0700", parent, perm)).
			WithHint("Run: chmod 0700 " + parent)
	}
	return nil
}

func validateExistingDevSigningKeyPerms(cleaned string, f *os.File) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := validateDevSigningKeyDirPerms(filepath.Dir(cleaned)); err != nil {
		return err
	}
	fileInfo, err := f.Stat()
	if err != nil {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot stat dev signing key %s", cleaned)).WithCause(err)
	}
	if perm := fileInfo.Mode().Perm(); perm&0o077 != 0 {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("dev signing key %s has overly permissive mode %04o; expected 0600", cleaned, perm)).
			WithHint("Run: chmod 0600 " + cleaned)
	}
	return nil
}

func rejectSymlinkKeyPath(cleaned string) error {
	if info, err := os.Lstat(cleaned); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing symlinked dev signing key %s", cleaned))
		}
		if !info.Mode().IsRegular() {
			return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing non-regular dev signing key %s", cleaned))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot inspect dev signing key %s", cleaned)).WithCause(err)
	}

	parent := filepath.Dir(cleaned)
	if err := rejectSymlinkDir(parent, "parent directory"); err != nil {
		return err
	}
	if filepath.Base(parent) == "somewhere" {
		cfgDir := filepath.Dir(parent)
		if err := rejectSymlinkDir(cfgDir, "managed config directory"); err != nil {
			return err
		}
	}
	return nil
}

func rejectSymlinkDir(dir, label string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("cannot inspect dev signing key %s %s", label, dir)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("refusing symlinked dev signing key %s %s", label, dir))
	}
	if !info.IsDir() {
		return clierror.New("SW_UPDATE_DEV_KEY_INVALID", fmt.Sprintf("dev signing key %s %s is not a directory", label, dir))
	}
	return nil
}

// Verify checks the SSHSIG signature against message using expectedKey (which must match PublicKey).
func (p *ParsedSSHSig) Verify(message []byte, expectedKey ssh.PublicKey) error {
	if !bytes.Equal(expectedKey.Marshal(), p.PublicKey.Marshal()) {
		return clierror.New("SW_UPDATE_SIGNATURE_INVALID", "signature public key does not match trusted key")
	}
	var digest []byte
	switch p.HashAlgorithm {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		return clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("unsupported SSHSIG hash algorithm %q", p.HashAlgorithm))
	}
	signedPayload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: p.Namespace,
		Reserved:  p.Reserved,
		HashAlg:   p.HashAlgorithm,
		Hash:      digest,
	}
	signedData := append([]byte(sshSigMagic), ssh.Marshal(signedPayload)...)
	if err := expectedKey.Verify(signedData, &p.Signature); err != nil {
		return clierror.New("SW_UPDATE_SIGNATURE_INVALID", "release manifest signature verification failed").WithCause(err)
	}
	return nil
}

func writeSSHString(buf *bytes.Buffer, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data))) // #nosec G115 -- SSHSIG fields are small bounded blobs.
	buf.Write(lenBuf[:])
	buf.Write(data)
}

func readSSHString(data []byte, offset int) ([]byte, int, error) {
	if offset+4 > len(data) {
		return nil, 0, fmt.Errorf("truncated SSH string length at offset %d", offset)
	}
	n := int(binary.BigEndian.Uint32(data[offset : offset+4]))
	offset += 4
	if n < 0 || offset+n > len(data) {
		return nil, 0, fmt.Errorf("truncated SSH string payload of length %d at offset %d", n, offset)
	}
	out := make([]byte, n)
	copy(out, data[offset:offset+n])
	return out, offset + n, nil
}
