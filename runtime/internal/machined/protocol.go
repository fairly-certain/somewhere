package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/conversion"
)

const (
	ProtocolVersion               = 1
	DefaultSocket                 = "/run/sw-machined/api.sock"
	DefaultStateDir               = "/var/lib/sw-machined"
	AdminGroup                    = "sw-admin"
	protocolHeader                = "X-Sw-Runtime-Protocol"
	maxMessageSize                = 8 << 20
	BaseDataWriterFenceCapability = "base-data-writer-fence"
)

type Status struct {
	Protocol       int      `json:"protocol"`
	RegistrySchema int      `json:"registry_schema"`
	Capabilities   []string `json:"capabilities"`
	// RegistryID is written once with the registry. ReleaseStatus leaves it
	// empty; the service reports its own.
	RegistryID string `json:"registry_id,omitempty"`
}

// ReleaseStatus describes this executable, without opening a registry or host resources.
// It declares available source capabilities, not native qualification.
func ReleaseStatus() Status {
	return Status{Protocol: ProtocolVersion, RegistrySchema: registryVersion, Capabilities: []string{"conversion-ledger", "volume-snapshot-inventory", artifactCapability, vmmCapability, machineCapability, baseBuilderCapability, builderStorageCapability, completeBuilderPreparationCapability, destructionReservationCapability, processRetirementCapability, fileCleanupCapability, networkCleanupCapability, storageCleanupCapability, accountCleanupCapability, machineRetirementCapability, machineDestructionCapability, suspensionCapability, resumeCapability, resumeClockCapability, resumeNetworkCapability, memoryCleanupCapability, stateRetirementCapability, launchHistoryCapability, machineLaunchHistoryCapability, builderSealCapability, builderPreparationCapability, applicationPreparationCapability, baseVerificationCapability, baseInspectionCapability, baseProbeCapability, builderCaptureCapability, completeBuilderCaptureCapability, BaseDataWriterFenceCapability, baseGenerationCapability, completeCandidateCapability, completeVerificationCapability, baseCampaignCapability, LocalGateCapability, basePublicationCapability, publishedCloneCapability, publicBuildCapability, ExternalBasePackCapability, publicDataCapability, publicSealingCapability, reusableImageCapability, guestIdentityCapability, storageCapability, diskCapability, dataVolumeCapability, storageLayoutCapability, singleRootLayoutCapability, storageDeviceIdentityCapability, storageLayoutReviewCapability, diskGenerationCapability, generationLivenessCapability, generationRetirementCapability, generationCloneCapability, multiDiskLifecycleCapability, rootCheckpointCapability, rootRestoreCapability, portableExportCapability, portableGenerationExportCapability, portableImportCapability, portableStorageCapability, portableRestoreCapability, portableCompleteRestoreCapability, applicationRestoreCapability, restoreCancellationCapability, identityCapability, launchReviewCapability, lifecycleCapability, guestExecutionCapability, networkCapability, networkCarrierCapability, networkServicesCapability, networkFirewallCapability, networkedCanaryCapability, networkResolverCapability, coldMachineCapability, machineObservationCapability, machineObservationFilterCapability, bootLogCapability, exitStatusCapability, captureCapability, brokerChannelCapability}}
}

type Options struct {
	StateDir string
	Socket   string
	GroupID  int
}

// apiError keeps each path's stable code and message. Stepped paths add the
// step that failed and its cause; older runtimes leave both empty.
type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Step    string `json:"step,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// RuntimeError is a refusal returned by the host runtime. Step and Detail say
// where and why a stepped operation stopped; they are empty for other paths.
type RuntimeError struct {
	Status  int
	Code    string
	Message string
	Step    string
	Detail  string
}

const (
	runtimeErrorPrefix = "host runtime "
	runtimeStepPrefix  = "step: "
	runtimeDetailLabel = "detail: "
)

// Error keeps the historical first line and adds the step and detail on their
// own lines, so a command's stderr carries them to its caller unchanged.
func (e *RuntimeError) Error() string {
	text := runtimeErrorPrefix + e.Code + ": " + e.Message
	if e.Step != "" {
		text += "\n" + runtimeStepPrefix + e.Step
	}
	if e.Detail != "" {
		text += "\n" + runtimeDetailLabel + e.Detail
	}
	return text
}

// FailedStep reports the step and detail for callers that print them apart.
func (e *RuntimeError) FailedStep() (string, string) { return e.Step, e.Detail }

// ParseRuntimeError recovers a refusal printed by a `forge host runtime`
// command, such as the stderr a backend reads from its runner.
func ParseRuntimeError(text string) (*RuntimeError, bool) {
	var result *RuntimeError
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if result == nil {
			index := strings.Index(line, runtimeErrorPrefix)
			if index < 0 {
				continue
			}
			code, message, found := strings.Cut(line[index+len(runtimeErrorPrefix):], ": ")
			if !found || code == "" || strings.ContainsAny(code, " \t") {
				continue
			}
			result = &RuntimeError{Code: code, Message: message}
			continue
		}
		if step, found := strings.CutPrefix(line, runtimeStepPrefix); found && result.Step == "" {
			result.Step = step
		} else if detail, found := strings.CutPrefix(line, runtimeDetailLabel); found && result.Detail == "" {
			result.Detail = detail
		}
	}
	return result, result != nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(protocolHeader, strconv.Itoa(ProtocolVersion))
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// Client connects only to one explicit Unix socket. It ignores HTTP proxy
// environment variables and never falls back to TCP or another host.
type Client struct {
	http   *http.Client
	socket string
	trace  func(RequestTrace)
}

// RequestTrace is one completed runtime request, for a caller that reports
// how long each request took.
type RequestTrace struct {
	Method   string
	Endpoint string
	Took     time.Duration
	Err      error
}

// SetTrace reports every later request to trace once it completes. Set it
// before the client is shared.
func (c *Client) SetTrace(trace func(RequestTrace)) { c.trace = trace }

func NewClient(socket string) *Client {
	if socket == "" {
		socket = DefaultSocket
	}
	return &Client{socket: socket, http: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
		}},
	}}
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) Status(ctx context.Context) (Status, error) {
	var result Status
	err := c.request(ctx, http.MethodGet, "/v1/status", nil, &result)
	return result, err
}

func (c *Client) RecordInventory(ctx context.Context, inventory conversion.Inventory) (InventoryReceipt, error) {
	var receipt InventoryReceipt
	err := c.request(ctx, http.MethodPost, "/v1/conversion/inventories", inventory, &receipt)
	return receipt, err
}

func (c *Client) Migrations(ctx context.Context) ([]Migration, error) {
	var result []Migration
	err := c.request(ctx, http.MethodGet, "/v1/conversion/migrations", nil, &result)
	return result, err
}

func (c *Client) request(ctx context.Context, method, endpoint string, value, target any) error {
	var body io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if len(data) > maxMessageSize {
			return errors.New("runtime request exceeds the message limit")
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://forge"+endpoint, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	return c.do(request, c.http, target)
}

func (c *Client) do(request *http.Request, client *http.Client, target any) (err error) {
	if c.trace != nil {
		started := time.Now()
		defer func() {
			c.trace(RequestTrace{Method: request.Method, Endpoint: request.URL.Path, Took: time.Since(started), Err: err})
		}()
	}
	request.Header.Set(protocolHeader, strconv.Itoa(ProtocolVersion))
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("contact local Forge host runtime: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.Header.Get(protocolHeader) != strconv.Itoa(ProtocolVersion) {
		return errors.New("host runtime protocol mismatch, install compatible CLI and runtime versions")
	}
	limited := &io.LimitedReader{R: response.Body, N: maxMessageSize + 1}
	decoder := json.NewDecoder(limited)
	if response.StatusCode != http.StatusOK {
		var result apiError
		if err := decoder.Decode(&result); err != nil {
			return fmt.Errorf("host runtime returned HTTP %d", response.StatusCode) //nolint:gocritic // debt(cause): drops the host runtime response decode error
		}
		return &RuntimeError{Status: response.StatusCode, Code: result.Code, Message: result.Message, Step: result.Step, Detail: result.Detail}
	}
	err = decoder.Decode(target)
	if limited.N == 0 {
		return errors.New("host runtime response exceeds the message limit; install a runtime and CLI supporting bounded history reads")
	}
	if err != nil {
		return fmt.Errorf("decode Forge host runtime response: %w", err)
	}
	return nil
}
