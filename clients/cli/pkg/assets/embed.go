package assets

import "embed"

// DefaultConfig contains Forge's non-secret built-in configuration.
//
//go:embed default-config.yaml
var DefaultConfig []byte

// RepositoryManifest is empty by default; workload packs supply repository lists.
var RepositoryManifest []byte

// ProvisionBundle is the self-contained machine provisioning payload.
//
//go:embed provision
var ProvisionBundle embed.FS

//go:embed host/prerequisites-linux.sh
var HostPrerequisites []byte

//go:embed host/install-runtime-linux.sh
var HostRuntimeInstaller []byte

// RuntimeBundle holds the closed, credential-free Linux bootstrap image recipe.
//
//go:embed runtime
var RuntimeBundle embed.FS

// GuestToolchain is the POSIX sh snippet that puts a guest's Node, JDK and
// tool directories on PATH without bash startup files; forge exec runs it
// before every command and provisioning sources it from ~/.profile.
//
//go:embed provision/guest/toolchain.sh
var GuestToolchain string

// Skills holds the agent skills (Agent Skills SKILL.md format) Forge installs
// into hosts and guests. The repository exposes the same directory through the
// .agents/skills, .claude/skills, and skills symlinks.
//
//go:embed skills
var Skills embed.FS
