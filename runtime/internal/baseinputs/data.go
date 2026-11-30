package baseinputs

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	dataPlanName = "data-plan.json"

	// SchemaDependencyPolicy identifies the canonical schema dependency selection policy.
	SchemaDependencyPolicy = "selected-namespace-dependencies-v1"
)

// ErrDataPackUnavailable is returned when tenant-slice database preparation or
// sealing verification is invoked without a workload pack data provider registered.
var ErrDataPackUnavailable = errors.New("tenant-slice database preparation has been extracted to an external workload pack; no data provider is registered")

var dataIdentifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// DataTableResult records one table's slice observation inside a DataResult receipt.
type DataTableResult struct {
	Table   string `json:"table" yaml:"table"`
	Mode    string `json:"mode" yaml:"mode"`
	Before  int64  `json:"before" yaml:"before"`
	After   int64  `json:"after" yaml:"after"`
	Added   int64  `json:"added" yaml:"added"`
	Skipped bool   `json:"skipped" yaml:"skipped"`
	Error   string `json:"error,omitempty" yaml:"error,omitempty"`
}

// DataFetchResult records a completed full-slice fetch receipt.
type DataFetchResult struct {
	Tenant  int               `json:"tenant" yaml:"tenant"`
	Since   string            `json:"since" yaml:"since"`
	Fetched string            `json:"fetched" yaml:"fetched"`
	Tables  []DataTableResult `json:"tables" yaml:"tables"`
}

// DataSchemaSnapshot identifies the exact filtered DDL and its resolved namespaces.
type DataSchemaSnapshot struct {
	SHA256     string   `json:"sha256" yaml:"sha256"`
	Namespaces []string `json:"namespaces" yaml:"namespaces"`
}

func (s DataSchemaSnapshot) Validate(core string) error {
	decoded, err := hex.DecodeString(s.SHA256)
	if err != nil || len(decoded) != 32 || s.SHA256 != strings.ToLower(s.SHA256) {
		return errors.New("invalid schema snapshot digest")
	}
	if len(s.Namespaces) == 0 || len(s.Namespaces) > 512 || !slices.IsSorted(s.Namespaces) || !slices.Contains(s.Namespaces, "public") || !slices.Contains(s.Namespaces, core) {
		return errors.New("invalid schema dependency selection")
	}
	for index, name := range s.Namespaces {
		if name == "" || len(name) > 63 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "pg_") || name == "information_schema" || index > 0 && s.Namespaces[index-1] == name {
			return errors.New("invalid schema dependency namespace")
		}
	}
	return nil
}

// ValidateBaseSliceReceipt checks the generic producer receipt contract without
// connecting to a database or hardcoding pack-specific table tables.
func ValidateBaseSliceReceipt(expected DataFetchResult) error {
	if expected.Tenant < 1 || len(expected.Tables) == 0 {
		return errors.New("base data requires a completed full slice")
	}
	if _, err := time.Parse(time.DateOnly, expected.Since); err != nil {
		return fmt.Errorf("base data has an invalid slice date: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, expected.Fetched); err != nil {
		return fmt.Errorf("base data has an invalid completion time: %w", err)
	}
	seen := make(map[string]bool, len(expected.Tables))
	for _, table := range expected.Tables {
		if !dataIdentifierPattern.MatchString(table.Table) || len(table.Table) > 63 || seen[table.Table] || table.Error != "" || table.Before < 0 || table.After < 0 || table.Added != table.After-table.Before {
			return errors.New("base data has an invalid or repeated table observation")
		}
		seen[table.Table] = true
		if table.Skipped {
			if table.Mode != "skipped" || table.Before != 0 || table.After != 0 {
				return errors.New("base data has an invalid skipped-table observation")
			}
			continue
		}
		if table.Mode != "tenant" && table.Mode != "shared" && table.Mode != "windowed" {
			return errors.New("base data has an invalid table selection policy")
		}
	}
	return nil
}

// DataPlan approves a future complete tenant-slice preparation. It contains
// no credentials and is not evidence that any database operation completed.
type DataPlan struct {
	Schema            int           `json:"schema" yaml:"schema"`
	Build             PreparedBuild `json:"build" yaml:"build"`
	BuildResult       BuildResult   `json:"build_result" yaml:"build_result"`
	BuildResultSHA256 string        `json:"build_result_sha256" yaml:"build_result_sha256"`
	CompanionSHA256   string        `json:"companion_sha256" yaml:"companion_sha256"`
	DatabaseHost      string        `json:"database_host" yaml:"database_host"`
	DatabasePort      int           `json:"database_port" yaml:"database_port"`
	SelectionPolicy   string        `json:"selection_policy" yaml:"selection_policy"`
	SchemaPolicy      string        `json:"schema_policy,omitempty" yaml:"schema_policy,omitempty"`
}

type PreparedData struct {
	SHA256 string   `json:"sha256" yaml:"sha256"`
	Plan   DataPlan `json:"plan" yaml:"plan"`
}

// PrepareData freezes a completed build receipt and its existing public data
// selection. The caller obtains the receipt from the same live protected root.
func PrepareData(ctx context.Context, directory string, build PreparedBuild, receipt []byte, companion string) (PreparedData, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedData{}, err
	}
	if len(receipt) > 1<<20 {
		return PreparedData{}, errors.New("build result exceeds the metadata size limit")
	}
	cfg, err := buildConfiguration(build.Plan)
	if err != nil {
		return PreparedData{}, err
	}
	var result BuildResult
	if err := decode(receipt, &result); err != nil {
		return PreparedData{}, err
	}
	canonical, err := canonicalPlan(result)
	if err != nil || !bytes.Equal(receipt, canonical) {
		return PreparedData{}, errors.New("build result is not a canonical completed receipt")
	}
	host := cfg.Database.Host
	if build.Plan.Spec.Network != nil && build.Plan.Spec.Network.Mode == "forward" {
		host = build.Plan.Spec.Target.HostAlias
	}
	plan := DataPlan{Schema: 1, Build: build, BuildResult: result, BuildResultSHA256: sum(receipt), CompanionSHA256: companion, DatabaseHost: host, DatabasePort: cfg.Database.Port, SelectionPolicy: "somewhere-data-plan-v1", SchemaPolicy: SchemaDependencyPolicy}
	if err := validateDataPlan(plan); err != nil {
		return PreparedData{}, err
	}
	data, err := canonicalPlan(plan)
	if err != nil {
		return PreparedData{}, err
	}
	approved, err := publishPlan(ctx, directory, dataPlanName, data)
	if err != nil {
		return PreparedData{}, err
	}
	return PreparedData{SHA256: approved, Plan: plan}, nil
}

// LoadData reads the exact approval without contacting a guest or database.
func LoadData(ctx context.Context, directory, approved string) (PreparedData, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedData{}, err
	}
	data, err := readApprovedPlan(ctx, directory, dataPlanName, approved)
	if err != nil {
		return PreparedData{}, err
	}
	return decodeDataPlan(data, approved)
}

func decodeDataPlan(data []byte, approved string) (PreparedData, error) {
	if len(data) > 1<<20 || sum(data) != approved {
		return PreparedData{}, errors.New("data plan differs from its approved bytes")
	}
	var plan DataPlan
	if err := decode(data, &plan); err != nil {
		return PreparedData{}, err
	}
	if err := validateDataPlan(plan); err != nil {
		return PreparedData{}, err
	}
	canonical, err := canonicalPlan(plan)
	if err != nil || !bytes.Equal(data, canonical) {
		return PreparedData{}, errors.New("data plan is not a canonical producer document")
	}
	return PreparedData{SHA256: approved, Plan: plan}, nil
}

func validateDataPlan(plan DataPlan) error {
	if plan.SchemaPolicy != "" && plan.SchemaPolicy != SchemaDependencyPolicy {
		return errors.New("unsupported data schema selection policy")
	}
	cfg, err := buildConfiguration(plan.Build.Plan)
	if err != nil {
		return err
	}
	build, err := canonicalPlan(plan.Build.Plan)
	if err != nil || sum(build) != plan.Build.SHA256 {
		return errors.New("data plan contains a changed build approval")
	}
	result := plan.BuildResult
	if plan.Schema != 1 || !digestPattern.MatchString(plan.CompanionSHA256) || plan.SelectionPolicy != "somewhere-data-plan-v1" || result.Schema != 1 || result.PlanSHA256 != plan.Build.SHA256 || result.InputsSHA256 != plan.Build.Plan.InputsSHA256 || result.CompanionSHA256 != plan.Build.Plan.Spec.CompanionSHA256 || result.Target != plan.Build.Plan.Spec.Target || result.DatabasePolicy != "defer" || result.StartedAt.IsZero() || result.CompletedAt.IsZero() || result.CompletedAt.Before(result.StartedAt) || strings.TrimSpace(result.GuestBootID) == "" || len(result.Versions) == 0 {
		return errors.New("data plan requires the selected builder's completed deferred-database build")
	}
	if err := checkRecordedBuildVersions(cfg, result.Versions); err != nil {
		return err
	}
	if result.ConfigurationSHA256 != sum(cfg.Guest().Document()) {
		return errors.New("completed build configuration differs from its approval")
	}
	receipt, err := canonicalPlan(result)
	if err != nil || sum(receipt) != plan.BuildResultSHA256 {
		return errors.New("completed build receipt differs from its approved bytes")
	}
	host := cfg.Database.Host
	if plan.Build.Plan.Spec.Network != nil && plan.Build.Plan.Spec.Network.Mode == "forward" {
		host = plan.Build.Plan.Spec.Target.HostAlias
	}
	if plan.DatabaseHost != host || plan.DatabasePort != cfg.Database.Port {
		return errors.New("data route differs from the selected build's Somewhere gateway")
	}
	return validateLoopbackDatabaseTarget(cfg.Database.LocalHost, plan.DatabaseHost, cfg.Database.LocalPort, plan.DatabasePort, cfg.Database.LocalName, cfg.Database.Name)
}

func validateLoopbackDatabaseTarget(localHost, remoteHost string, localPort, remotePort int, localDB, remoteDB string) error {
	if !isLoopbackDataHost(localHost) {
		return errors.New("database reset requires a loopback local database host")
	}
	if isLoopbackDataHost(remoteHost) && localPort == remotePort && localDB == remoteDB {
		return errors.New("database reset target matches the configured remote database")
	}
	return nil
}

func isLoopbackDataHost(host string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return normalized == "localhost" || normalized == "127.0.0.1" || normalized == "::1"
}

// ValidateDataExecution separates passive inspection of legacy approvals from
// this executable's schema semantics. Changed semantics require a new approval.
func ValidateDataExecution(prepared PreparedData) error {
	if err := validateDataPlan(prepared.Plan); err != nil {
		return err
	}
	data, err := canonicalPlan(prepared.Plan)
	if err != nil || sum(data) != prepared.SHA256 {
		return errors.New("data execution differs from its approval")
	}
	if prepared.Plan.SchemaPolicy != SchemaDependencyPolicy {
		return errors.New("data execution requires a new approval with schema dependency selection")
	}
	return nil
}

func canonicalPlan(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	return append(data, '\n'), err
}
