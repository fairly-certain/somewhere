package updater

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"golang.org/x/crypto/ssh"
)

const (
	sshSigMagic   = "SSHSIG"
	sshSigVersion = uint32(1)
	sshSigPEMType = "SSH SIGNATURE"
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
	if namespace != expectedNamespace {
		return nil, clierror.New("SW_UPDATE_SIGNATURE_NAMESPACE", fmt.Sprintf("release signature namespace %q does not match %q", namespace, expectedNamespace))
	}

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
