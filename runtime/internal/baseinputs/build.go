package baseinputs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
)

const buildPlanName = "build-plan.json"

var resourcePattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var guestUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
var urlHostPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)
var stableVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// BuildTarget binds this plan to the protected builder and its retained root.
// The host client checks this binding again before opening the guest stream.
type BuildTarget struct {
	MachineID      string `json:"machine_id" yaml:"machine_id"`
	RootID         string `json:"root_id" yaml:"root_id"`
	RootGUID       string `json:"root_guid" yaml:"root_guid"`
	GuestUser      string `json:"guest_user" yaml:"guest_user"`
	GuestMachineID string `json:"guest_machine_id" yaml:"guest_machine_id"`
	KernelRelease  string `json:"kernel_release" yaml:"kernel_release"`
	URLHost        string `json:"url_host" yaml:"url_host"`
	HostAlias      string `json:"host_alias" yaml:"host_alias"`
}

type BuildRequest struct {
	Target          BuildTarget       `json:"target" yaml:"target"`
	Platform        string            `json:"platform" yaml:"platform"`
	CompanionSHA256 string            `json:"companion_sha256" yaml:"companion_sha256"`
	GuestSettings   map[string]string `json:"guest_settings" yaml:"guest_settings"`
	Network         *BuildNetwork     `json:"network,omitempty" yaml:"network,omitempty"`
	Pack            *ProvisionPack    `json:"pack,omitempty" yaml:"pack,omitempty"`
}

// BuildNetwork freezes the route to private packages. The proxy always binds
// the selected Forge gateway; it cannot select an unrelated bridge or host mount.
type BuildNetwork struct {
	Mode            string `json:"mode" yaml:"mode"`
	SocksPort       uint16 `json:"socks_port,omitempty" yaml:"socks_port,omitempty"`
	RegistryAddress string `json:"registry_address,omitempty" yaml:"registry_address,omitempty"`
}

type BuildPlan struct {
	Schema       int          `json:"schema" yaml:"schema"`
	InputsSHA256 string       `json:"inputs_sha256" yaml:"inputs_sha256"`
	Spec         BuildRequest `json:"spec" yaml:"spec"`
}

// PreparedBuild approves build inputs, never a completed or verified base.
type PreparedBuild struct {
	SHA256 string    `json:"sha256" yaml:"sha256"`
	Plan   BuildPlan `json:"plan" yaml:"plan"`
}

// PrepareBuild freezes the complete public guest configuration and checks that
// the approved input set carries this companion's exact provisioning recipe.
func PrepareBuild(ctx context.Context, inputs, approved, directory string, request BuildRequest) (PreparedBuild, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedBuild{}, err
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return PreparedBuild{}, errors.New("build-plan directory must be a clean absolute path")
	}
	plan := BuildPlan{Schema: 1, InputsSHA256: approved, Spec: request}
	if _, err := buildConfiguration(plan); err != nil {
		return PreparedBuild{}, err
	}
	checked, err := Verify(ctx, inputs, approved)
	if err != nil {
		return PreparedBuild{}, err
	}
	if err := checkBuildRecipe(checked); err != nil {
		return PreparedBuild{}, err
	}
	plan.Spec.Pack = checked.Plan.Pack
	if err := CheckMirrorHost(checked.Plan, request.Target.HostAlias); err != nil {
		return PreparedBuild{}, err
	}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return PreparedBuild{}, err
	}
	approvedPlan, err := publishPlan(ctx, directory, buildPlanName, append(data, '\n'))
	if err != nil {
		return PreparedBuild{}, err
	}
	return PreparedBuild{SHA256: approvedPlan, Plan: plan}, nil
}

func LoadBuild(ctx context.Context, directory, approved string) (PreparedBuild, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedBuild{}, err
	}
	if err := ctx.Err(); err != nil {
		return PreparedBuild{}, err
	}
	if !digestPattern.MatchString(approved) {
		return PreparedBuild{}, errors.New("an approved build-plan SHA-256 is required")
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return PreparedBuild{}, err
	}
	defer func() { _ = root.Close() }()
	if err := checkPlanNames(root, buildPlanName, false); err != nil {
		return PreparedBuild{}, err
	}
	data, err := readSmall(root, buildPlanName)
	if err != nil {
		return PreparedBuild{}, err
	}
	return decodeBuildPlan(data, approved)
}

func decodeBuildPlan(data []byte, approved string) (PreparedBuild, error) {
	if sum(data) != approved {
		return PreparedBuild{}, errors.New("build plan differs from approved bytes")
	}
	var plan BuildPlan
	if err := decode(data, &plan); err != nil {
		return PreparedBuild{}, err
	}
	if _, err := buildConfiguration(plan); err != nil {
		return PreparedBuild{}, err
	}
	canonical, err := json.MarshalIndent(plan, "", "  ")
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return PreparedBuild{}, errors.New("build plan is not a canonical producer document")
	}
	return PreparedBuild{SHA256: approved, Plan: plan}, nil
}

func buildConfiguration(plan BuildPlan) (config.Config, error) {
	target := plan.Spec.Target
	guid, guidErr := strconv.ParseUint(target.RootGUID, 10, 64)
	address, addressErr := netip.ParseAddr(target.HostAlias)
	if plan.Schema != 1 || !digestPattern.MatchString(plan.InputsSHA256) || !digestPattern.MatchString(plan.Spec.CompanionSHA256) || !slices.Contains([]string{"linux-amd64", "linux-arm64"}, plan.Spec.Platform) || !resourcePattern.MatchString(target.MachineID) || !resourcePattern.MatchString(target.RootID) || !resourcePattern.MatchString(target.GuestMachineID) || target.KernelRelease == "" || strings.ContainsAny(target.KernelRelease, "/\\ \t\r\n\x00") || guidErr != nil || guid == 0 || !guestUserPattern.MatchString(target.GuestUser) || !urlHostPattern.MatchString(target.URLHost) || strings.Contains(target.URLHost, "..") || strings.HasSuffix(target.URLHost, ".") || addressErr != nil || !address.Is4() || !address.IsGlobalUnicast() {
		return config.Config{}, errors.New("invalid base build target, inputs or companion identity")
	}
	if plan.Spec.Pack != nil && !plan.Spec.Pack.valid() {
		return config.Config{}, errors.New("invalid provisioning pack in base build plan")
	}
	env := map[string]string{}
	var keys []string
	for _, field := range config.Fields() {
		if field.Scope == config.ScopeHost || field.Sensitive {
			continue
		}
		value, ok := plan.Spec.GuestSettings[field.Key]
		if !ok || field.Env == "" {
			return config.Config{}, errors.New("build plan must freeze every public guest setting")
		}
		env[field.Env] = value
		keys = append(keys, field.Key)
	}
	if len(keys) != len(plan.Spec.GuestSettings) {
		return config.Config{}, errors.New("build plan contains host, sensitive or unknown settings")
	}
	cfg, err := config.Load(config.Options{GlobalPath: os.DevNull, HomeDir: "/home/" + target.GuestUser, Username: target.GuestUser, Guest: true, LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }})
	if err != nil {
		return config.Config{}, err
	}
	if !reflect.DeepEqual(cfg.Guest().Applied(), plan.Spec.GuestSettings) {
		return config.Config{}, errors.New("build settings are incomplete or noncanonical")
	}
	if route := plan.Spec.Network; route != nil {
		address, err := netip.ParseAddr(route.RegistryAddress)
		if (route.Mode != gateway.ModeDirect && route.Mode != gateway.ModeForward) ||
			(route.Mode == gateway.ModeDirect && (route.SocksPort != 0 || route.RegistryAddress != "")) ||
			(route.Mode == gateway.ModeForward && (route.SocksPort == 0 || err != nil || !address.Is4() || !address.IsGlobalUnicast())) {
			return config.Config{}, errors.New("invalid approved base build network route")
		}
	}
	if err := checkToolchainSelections(plan.Spec.GuestSettings); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

func checkBuildRecipe(checked Checked) error {
	if pack := checked.Plan.Pack; pack != nil {
		if !pack.valid() || checked.Plan.ProvisionSHA256 != pack.ArchiveSHA256 ||
			len(checked.Files) < 2 || checked.Files[1] != (File{Name: provisionName, SHA256: pack.ArchiveSHA256, Bytes: pack.ArchiveBytes}) {
			return errors.New("base build requires the exact provisioning pack archive")
		}
		return nil
	}
	data, err := provisionArchive()
	if err != nil {
		return err
	}
	if checked.Plan.ProvisionSHA256 != sum(data) || len(checked.Files) < 2 || checked.Files[1] != (File{Name: provisionName, SHA256: sum(data), Bytes: int64(len(data))}) {
		return errors.New("base build requires inputs captured by this companion's provisioning recipe")
	}
	return nil
}

// checkToolchainSelections refuses a base build whose toolchain settings a
// guest could resolve differently later. A Java, Maven or Node setting selects
// a pin in the provisioning recipe's toolchains.json, and pnpm and yarn select
// the pinned version exactly or by major; the recipe's digest is frozen in the
// plan, so the pin is as exact as the version. Every other toolchain version
// must be exact itself.
func checkToolchainSelections(settings map[string]string) error {
	pins, err := assets.ReadToolchainPins()
	if err != nil {
		return err
	}
	for _, field := range config.Fields() {
		if !strings.HasPrefix(field.Key, "toolchain.") || slices.Contains([]string{"toolchain.build_headroom_mib", "toolchain.build_timeout"}, field.Key) {
			continue
		}
		for _, version := range strings.Fields(settings[field.Key]) {
			var pinned bool
			switch field.Key {
			case "toolchain.java_services", "toolchain.java_services_extra":
				_, pinned = pins.Java[version]
			case "toolchain.maven":
				_, pinned = pins.Maven[version]
			case "toolchain.node_default", "toolchain.node_extra":
				_, pinned = pins.Node[version]
			case "toolchain.pnpm", "toolchain.yarn":
				pinned = pins.SelectsNPM(strings.TrimPrefix(field.Key, "toolchain."), version)
			default:
				pinned = stableVersionPattern.MatchString(version)
			}
			if !pinned {
				return fmt.Errorf("%s must select a version toolchains.json pins before a base build: %s", field.Key, version)
			}
		}
	}
	return nil
}
