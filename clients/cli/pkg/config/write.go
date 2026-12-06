package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

var (
	errNoOpEdit = errors.New("config edit no-op")
	// ErrInstanceConflict reports that an instance ID is already registered under a different kind.
	ErrInstanceConflict = errors.New("instance kind conflict")
)

// GlobalPath is the host configuration file Load merges over the embedded defaults
// and the only file Somewhere itself writes. It checks ~/.config/somewhere/config.toml,
// then existing config.yaml under ~/.config/somewhere, defaulting to
// ~/.config/somewhere/config.toml when neither exists.
func GlobalPath(home string) string {
	dir := filepath.Join(home, ".config", "somewhere")
	configToml := filepath.Join(dir, "config.toml")
	if isRegularFile(configToml) {
		return configToml
	}
	configYaml := filepath.Join(dir, "config.yaml")
	if isRegularFile(configYaml) {
		return configYaml
	}
	return configToml
}

// SetVPNPlacement rewrites vpn.placement in the file at path, keeping every other key
// and comment: the file is edited as a YAML node tree rather than re-encoded from a Config
// struct, which would otherwise flatten the whole file into Forge's defaults. A missing
// file is created with just this setting.
func SetVPNPlacement(path, placement string) error {
	if placement != "remote" && placement != "local" && placement != "native" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("VPN placement %q must be remote, local or native", placement))
	}
	return Edit(path, func(root *yaml.Node) error {
		setMappingValue(mappingValue(root, "vpn"), "placement", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: placement})
		return nil
	})
}

// SelectImportedBase compares the persisted head and retains every admitted
// generation, including sources still used to recognise older ticket clones.
func SelectImportedBase(path, expected, next string) error {
	if !runtimeMachineIDPattern.MatchString(expected) || !runtimeMachineIDPattern.MatchString(next) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "base selection requires exact generation IDs")
	}
	return Edit(path, func(root *yaml.Node) error {
		firecracker := mappingValue(root, "firecracker")
		var current []string
		for i := 0; i+1 < len(firecracker.Content); i += 2 {
			if firecracker.Content[i].Value == "imported_base_generations" {
				if err := firecracker.Content[i+1].Decode(&current); err != nil {
					return err
				}
			}
		}
		if len(current) == 0 || current[0] != expected {
			return clierror.New("SW_BASE_HEAD_CHANGED", "the selected imported base changed; retain the candidate and inspect the current selection")
		}
		values := []string{next}
		for _, id := range current {
			if id != next {
				values = append(values, id)
			}
		}
		sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, id := range values {
			sequence.Content = append(sequence.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: id})
		}
		setMappingValue(firecracker, "imported_base_generations", sequence)
		return nil
	})
}

var hostBackendKeys = []struct {
	kind string
	keys []string
}{
	{kind: "firecracker", keys: []string{"socket", "arch", "imported_machine_ids"}},
	{kind: "apple", keys: []string{"image"}},
}

// implicitHostBackendInstance mirrors sw_config::instances (core/config/src/lib.rs):
// when no instances list is present, a backend = "firecracker"|"apple" setting or a
// [firecracker] / [apple] section defines an implicit "local" instance carrying the
// backend's recognized configuration keys.
func implicitHostBackendInstance(root *yaml.Node) (string, *yaml.Node, bool) {
	if root == nil || root.Kind != yaml.MappingNode {
		return "", nil, false
	}
	var named string
	sections := map[string]*yaml.Node{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		v := root.Content[i+1]
		switch k {
		case "backend":
			if v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
				named = strings.TrimSpace(v.Value)
			}
		case "firecracker", "apple":
			if v.Kind == yaml.MappingNode {
				sections[k] = v
			}
		}
	}
	var chosenKind string
	var chosenKeys []string
	for _, hb := range hostBackendKeys {
		if named != "" {
			if named == hb.kind {
				chosenKind = hb.kind
				chosenKeys = hb.keys
				break
			}
		} else if _, ok := sections[hb.kind]; ok {
			chosenKind = hb.kind
			chosenKeys = hb.keys
			break
		}
	}
	if chosenKind == "" {
		return "", nil, false
	}
	cfg := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
	if sec := sections[chosenKind]; sec != nil {
		allowed := map[string]bool{}
		for _, k := range chosenKeys {
			allowed[k] = true
		}
		for i := 0; i+1 < len(sec.Content); i += 2 {
			k := sec.Content[i].Value
			if allowed[k] {
				cfg.Style = 0
				cfg.Content = append(
					cfg.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
					cloneYAMLNode(sec.Content[i+1]),
				)
			}
		}
	}
	return chosenKind, cfg, true
}

func cloneYAMLNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := *n
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			cp.Content[i] = cloneYAMLNode(child)
		}
	}
	return &cp
}

// DefaultDockerWorkspaceImage is the multi-architecture Ubuntu 24.04 digest from
// clients/cli/pkg/assets/runtime/image/pins.json, seeded when adding or bootstrapping
// a local "docker" instance without an explicit image so sw-kind-docker's required
// digest-pinned image schema passes out of the box.
const DefaultDockerWorkspaceImage = "ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac"

func defaultInstanceConfigForKind(kind string) map[string]string {
	if kind == "docker" {
		return map[string]string{"image": DefaultDockerWorkspaceImage}
	}
	return nil
}

func buildConfigMappingNode(kv map[string]string) *yaml.Node {
	if len(kv) == 0 {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	// Deterministic key order for reproducible TOML/YAML encoding.
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, k := range keys {
		node.Content = append(
			node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: kv[k]},
		)
	}
	return node
}

func hasConfiguredProviderNode(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := root.Content[i+1]
		switch key {
		case "instances":
			if val.Kind == yaml.SequenceNode && len(val.Content) > 0 {
				return true
			}
		case "backend":
			if val.Kind == yaml.ScalarNode && strings.TrimSpace(val.Value) != "" && val.Tag != "!!null" {
				return true
			}
		case "firecracker", "apple":
			if val.Kind == yaml.MappingNode {
				return true
			}
		}
	}
	return false
}

// UpsertInstance adds an instance entry to config.toml or config.yaml under the shared
// configuration lock, change-detection, and writer-sidecar machinery, seeding kind-required
// default configuration keys (such as Docker's digest-pinned image) when creating a new entry.
func UpsertInstance(path, instanceID, kind string) (bool, error) {
	return UpsertInstanceWithConfig(path, instanceID, kind, nil)
}

// UpsertInstanceWithConfig behaves like UpsertInstance and seeds explicitConfig (falling back
// to defaultInstanceConfigForKind(kind) when explicitConfig is empty) on newly inserted entries.
// When instanceID is already registered under the same kind and explicitConfig is non-empty,
// explicitConfig keys are merged into its configuration mapping if any value differs.
func UpsertInstanceWithConfig(path, instanceID, kind string, explicitConfig map[string]string) (bool, error) {
	cfg := explicitConfig
	if len(cfg) == 0 {
		cfg = defaultInstanceConfigForKind(kind)
	}
	added := false
	err := Edit(path, func(root *yaml.Node) error {
		return upsertInstanceInRoot(path, root, instanceID, kind, cfg, explicitConfig, &added)
	})
	if errors.Is(err, errNoOpEdit) {
		return false, nil
	}
	return added, err
}

// findProviderOwnerContext returns the name of any context other than excludeCtx whose
// contexts.<ctx>.providers sequence already lists instanceID, or "" if none does.
func findProviderOwnerContext(root *yaml.Node, instanceID, excludeCtx string) string {
	if root == nil || root.Kind != yaml.MappingNode || instanceID == "" {
		return ""
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "contexts" || root.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		contexts := root.Content[i+1]
		for j := 0; j+1 < len(contexts.Content); j += 2 {
			otherCtx := contexts.Content[j].Value
			if otherCtx == excludeCtx || contexts.Content[j+1].Kind != yaml.MappingNode {
				continue
			}
			ctxMap := contexts.Content[j+1]
			for k := 0; k+1 < len(ctxMap.Content); k += 2 {
				if ctxMap.Content[k].Value != "providers" || ctxMap.Content[k+1].Kind != yaml.SequenceNode {
					continue
				}
				for _, item := range ctxMap.Content[k+1].Content {
					if item.Kind == yaml.ScalarNode && strings.TrimSpace(item.Value) == instanceID {
						return otherCtx
					}
				}
			}
		}
	}
	return ""
}

// UpsertGCPProviderSetup atomically updates both the optional gcp compute instance and
// contexts.<contextName>.integrations.{gcp_account,gcp_config_dir} inside a single locked
// config.Edit transaction so an interrupted setup never pairs a new project with an old pin.
// Non-default contexts always bind the registered instance in contexts.<contextName>.providers
// so swd routes the instance to that context's isolated bundle session; cross-context instance
// collisions are refused with SW_PROVIDER_INSTANCE_CONFLICT.
func UpsertGCPProviderSetup(path, contextName, gcpAccount, gcpConfigDir, instanceID, project, zone string) error {
	ctxName := strings.TrimSpace(contextName)
	if !ValidContextName(ctxName) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q", contextName))
	}
	acct := strings.TrimSpace(gcpAccount)
	if !ValidGCPAccount(acct) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid gcp_account %q", gcpAccount))
	}
	dir := strings.TrimSpace(gcpConfigDir)
	if dir != "" && !ValidGCPConfigDir(dir) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid gcp_config_dir %q", gcpConfigDir))
	}
	err := Edit(path, func(root *yaml.Node) error {
		changed := false
		registeredInstance := ""
		trimmedInst := strings.TrimSpace(instanceID)
		trimmedProj := strings.TrimSpace(project)
		if trimmedProj != "" && trimmedInst != "" {
			if otherCtx := findProviderOwnerContext(root, trimmedInst, ctxName); otherCtx != "" {
				return clierror.New(
					"SW_PROVIDER_INSTANCE_CONFLICT",
					fmt.Sprintf("instance %q is already owned by context %q", trimmedInst, otherCtx),
				).WithHint("Pass --instance <id> to register GCP under a distinct instance ID.")
			}
			instCfg := map[string]string{
				"project": trimmedProj,
				"zone":    strings.TrimSpace(zone),
			}
			added := false
			if err := upsertInstanceInRoot(path, root, trimmedInst, "gcp", instCfg, instCfg, &added); err != nil && !errors.Is(err, errNoOpEdit) {
				return err
			} else if err == nil {
				changed = true
			}
			registeredInstance = trimmedInst
		}
		contextsNode := mappingValue(root, "contexts")
		ctxNode := mappingValue(contextsNode, ctxName)
		intNode := mappingValue(ctxNode, "integrations")
		if setScalarIfDifferent(intNode, "gcp_account", acct) {
			changed = true
		}
		if dir != "" && setScalarIfDifferent(intNode, "gcp_config_dir", dir) {
			changed = true
		}
		if registeredInstance != "" {
			var providersSeq *yaml.Node
			for i := 0; i+1 < len(ctxNode.Content); i += 2 {
				if ctxNode.Content[i].Value == "providers" && ctxNode.Content[i+1].Kind == yaml.SequenceNode {
					providersSeq = ctxNode.Content[i+1]
					break
				}
			}
			if ctxName != "default" {
				if providersSeq == nil {
					providersSeq = &yaml.Node{
						Kind: yaml.SequenceNode,
						Tag:  "!!seq",
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: registeredInstance},
						},
					}
					setMappingValue(ctxNode, "providers", providersSeq)
					changed = true
				} else {
					found := false
					for _, item := range providersSeq.Content {
						if item.Kind == yaml.ScalarNode && strings.TrimSpace(item.Value) == registeredInstance {
							found = true
							break
						}
					}
					if !found {
						providersSeq.Style = 0
						providersSeq.Content = append(providersSeq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: registeredInstance})
						changed = true
					}
				}
			} else if providersSeq != nil && len(providersSeq.Content) > 0 {
				found := false
				for _, item := range providersSeq.Content {
					if item.Kind == yaml.ScalarNode && strings.TrimSpace(item.Value) == registeredInstance {
						found = true
						break
					}
				}
				if !found {
					providersSeq.Style = 0
					providersSeq.Content = append(providersSeq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: registeredInstance})
					changed = true
				}
			}
		}
		if !changed {
			return errNoOpEdit
		}
		return nil
	})
	if errors.Is(err, errNoOpEdit) {
		return nil
	}
	return err
}

// UpsertContextGCPIntegration sets contexts.<contextName>.integrations.{gcp_account,gcp_config_dir}
// in config.toml (creating the context mapping when absent) and ensures instanceID is listed
// under contexts.<contextName>.providers when that context already restricts providers.
func UpsertContextGCPIntegration(path, contextName, gcpAccount, gcpConfigDir, instanceID string) error {
	return UpsertGCPProviderSetup(path, contextName, gcpAccount, gcpConfigDir, instanceID, "", "")
}

func setScalarIfDifferent(mapping *yaml.Node, key, want string) bool {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key && mapping.Content[i+1].Kind == yaml.ScalarNode && mapping.Content[i+1].Value == want {
			return false
		}
	}
	mapping.Style = 0
	setMappingValue(mapping, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: want})
	return true
}

// BootstrapInstanceIfUnconfigured atomically checks under Edit's advisory lock that root
// defines no instances and no host backend section before seeding (instanceID, kind),
// eliminating TOCTOU races during concurrent daemon setup.
func BootstrapInstanceIfUnconfigured(path, instanceID, kind string) (bool, error) {
	added := false
	err := Edit(path, func(root *yaml.Node) error {
		if hasConfiguredProviderNode(root) {
			return errNoOpEdit
		}
		return upsertInstanceInRoot(path, root, instanceID, kind, defaultInstanceConfigForKind(kind), nil, &added)
	})
	if errors.Is(err, errNoOpEdit) {
		return false, nil
	}
	return added, err
}

func mergeConfigKeysIntoItem(item *yaml.Node, kv map[string]string) bool {
	if len(kv) == 0 {
		return false
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	cfgNode := mappingValue(item, "configuration")
	changed := false
	for _, k := range keys {
		want := kv[k]
		matched := false
		for i := 0; i+1 < len(cfgNode.Content); i += 2 {
			if cfgNode.Content[i].Value == k && cfgNode.Content[i+1].Kind == yaml.ScalarNode && cfgNode.Content[i+1].Value == want {
				matched = true
				break
			}
		}
		if !matched {
			cfgNode.Style = 0
			setMappingValue(cfgNode, k, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: want})
			changed = true
		}
	}
	return changed
}

func upsertInstanceInRoot(path string, root *yaml.Node, instanceID, kind string, cfg, explicitCfg map[string]string, added *bool) error {
	var instances *yaml.Node
	hadInstancesKey := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "instances" && root.Content[i+1].Tag != "!!null" {
			instances = root.Content[i+1]
			hadInstancesKey = true
			break
		}
	}
	if instances == nil {
		instances = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		setMappingValue(root, "instances", instances)
	} else if instances.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: instances must be a sequence", path)
	}
	if !hadInstancesKey {
		if implicitKind, implicitCfg, ok := implicitHostBackendInstance(root); ok {
			if instanceID == "local" && kind != implicitKind {
				return fmt.Errorf("%w: %s already defines instance \"local\" (implicit host backend) with kind %q (cannot overwrite with %q)", ErrInstanceConflict, path, implicitKind, kind)
			}
			implicitEntry := &yaml.Node{
				Kind: yaml.MappingNode,
				Tag:  "!!map",
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "id"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "local"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "kind"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: implicitKind},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "configuration"},
					implicitCfg,
				},
			}
			instances.Content = append(instances.Content, implicitEntry)
			if instanceID == "local" && kind == implicitKind {
				_ = mergeConfigKeysIntoItem(implicitEntry, explicitCfg)
				*added = true
				return nil
			}
		}
	}
	for _, item := range instances.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		var existingID, existingKind string
		for i := 0; i+1 < len(item.Content); i += 2 {
			switch item.Content[i].Value {
			case "id":
				existingID = item.Content[i+1].Value
			case "kind":
				existingKind = item.Content[i+1].Value
			}
		}
		if existingID == instanceID {
			if existingKind != "" && existingKind != kind {
				return fmt.Errorf("%w: %s already defines instance %q with kind %q (cannot overwrite with %q)", ErrInstanceConflict, path, instanceID, existingKind, kind)
			}
			if mergeConfigKeysIntoItem(item, explicitCfg) {
				*added = true
				return nil
			}
			return errNoOpEdit
		}
	}
	entry := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "id"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: instanceID},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "kind"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: kind},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "configuration"},
			buildConfigMappingNode(cfg),
		},
	}
	instances.Content = append(instances.Content, entry)
	*added = true
	return nil
}

// HasConfiguredProvider reports whether the configuration file at path defines
// at least one provider instance or a host backend section (backend, firecracker,
// or apple). A missing or empty file returns (false, nil).
func HasConfiguredProvider(path string) (bool, error) {
	_, doc, err := readDocument(path)
	if err != nil {
		return false, err
	}
	if doc == nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return false, nil
	}
	return hasConfiguredProviderNode(doc.Content[0]), nil
}

// InstanceKind returns the configured kind for instanceID in path's instances list (or
// the implicit "local" host backend when instances is omitted), or ("", false, nil)
// when the file or instance does not exist.
func InstanceKind(path, instanceID string) (string, bool, error) {
	_, doc, err := readDocument(path)
	if err != nil {
		return "", false, err
	}
	if doc == nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", false, nil
	}
	root := doc.Content[0]
	hasInstancesKey := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "instances" || root.Content[i+1].Tag == "!!null" {
			continue
		}
		hasInstancesKey = true
		instances := root.Content[i+1]
		if instances.Kind != yaml.SequenceNode {
			return "", false, nil
		}
		for _, item := range instances.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			var id, kind string
			for j := 0; j+1 < len(item.Content); j += 2 {
				switch item.Content[j].Value {
				case "id":
					id = item.Content[j+1].Value
				case "kind":
					kind = item.Content[j+1].Value
				}
			}
			if id == instanceID {
				return kind, true, nil
			}
		}
	}
	if !hasInstancesKey && instanceID == "local" {
		if implicitKind, _, ok := implicitHostBackendInstance(root); ok {
			return implicitKind, true, nil
		}
	}
	return "", false, nil
}

// InstanceConfigValues returns the configured kind and scalar string configuration values
// for instanceID in path's instances list, or ("", nil, false, nil) when absent.
func InstanceConfigValues(path, instanceID string) (string, map[string]string, bool, error) {
	_, doc, err := readDocument(path)
	if err != nil {
		return "", nil, false, err
	}
	if doc == nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", nil, false, nil
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "instances" || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, item := range root.Content[i+1].Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			var id, kind string
			var cfgNode *yaml.Node
			for j := 0; j+1 < len(item.Content); j += 2 {
				switch item.Content[j].Value {
				case "id":
					id = item.Content[j+1].Value
				case "kind":
					kind = item.Content[j+1].Value
				case "configuration":
					if item.Content[j+1].Kind == yaml.MappingNode {
						cfgNode = item.Content[j+1]
					}
				}
			}
			if id == instanceID {
				vals := map[string]string{}
				if cfgNode != nil {
					for j := 0; j+1 < len(cfgNode.Content); j += 2 {
						if cfgNode.Content[j+1].Kind == yaml.ScalarNode {
							vals[cfgNode.Content[j].Value] = cfgNode.Content[j+1].Value
						}
					}
				}
				return kind, vals, true, nil
			}
		}
	}
	return "", nil, false, nil
}

// Edit applies mutate to the document at path and replaces the file
// atomically. Somewhere-owned edits are serialized through an exclusive lock on
// <path>.lock, and the document is read only once the lock is held, so two
// Somewhere processes editing different keys cannot lose each other's update
// (atomic replacement alone prevents partial reads, not lost updates). The
// lock cannot coordinate other editors: if the file changes between the read
// and the replacement, the edit is refused with SW_CONFIG_CHANGED and the
// file keeps the other editor's content. mutate receives the root mapping.
// The writer record beside the file then names this build as its writer and
// as the setter of every key the edit changed (writer.go).
func Edit(path string, mutate func(root *yaml.Node) error) error {
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	before, document, err := readDocument(path)
	if err != nil {
		return err
	}
	previous := leaves(document)
	if err := mutate(document.Content[0]); err != nil {
		return err
	}
	var buffer bytes.Buffer
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		var mapped map[string]any
		if err := document.Decode(&mapped); err != nil {
			return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot encode configuration %s", path)).WithCause(err)
		}
		if err := toml.NewEncoder(&buffer).Encode(mapped); err != nil {
			return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot encode configuration %s", path)).WithCause(err)
		}
	} else {
		encoder := yaml.NewEncoder(&buffer)
		encoder.SetIndent(2)
		if err := encoder.Encode(document); err != nil {
			return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot encode configuration %s", path)).WithCause(err)
		}
		if err := encoder.Close(); err != nil {
			return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot encode configuration %s", path)).WithCause(err)
		}
	}
	current, readErr := os.ReadFile(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return clierror.New("SW_CONFIG_READ_FAILED", fmt.Sprintf("cannot read configuration %s", path)).WithCause(readErr)
	}
	if !bytes.Equal(current, before) {
		return clierror.New("SW_CONFIG_CHANGED", fmt.Sprintf("configuration %s changed while Somewhere was editing it", path)).
			WithHint("Nothing was written. Retry once the other editor has finished.")
	}
	if err := writeFile(path, buffer.Bytes()); err != nil {
		return err
	}
	return recordWriter(path, previous, leaves(document))
}

// lockFile takes an exclusive advisory lock, blocking until it is held, and
// returns the release function. The lock file is left in place: removing it
// would let a later locker open a different inode and lock nothing.
func lockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot create %s", filepath.Dir(path))).WithCause(err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot open lock %s", path)).WithCause(err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot lock %s", path)).WithCause(err)
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

// readDocument parses path into a document node, or builds an empty mapping
// document when the file does not exist yet. It also returns the bytes it
// read, so the caller can tell whether the file changed before replacing it.
func readDocument(path string) ([]byte, *yaml.Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, nil, clierror.New("SW_CONFIG_READ_FAILED", fmt.Sprintf("cannot read configuration %s", path)).WithCause(err)
		}
		data = nil
	}
	var document yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		normalized, normErr := normalizeConfigDocument(path, data)
		if normErr != nil {
			return nil, nil, normErr
		}
		if len(bytes.TrimSpace(normalized)) > 0 {
			if err := yaml.Unmarshal(normalized, &document); err != nil {
				return nil, nil, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s", path)).WithCause(err)
			}
		}
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return nil, nil, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s is not a mapping", path))
	}
	return data, &document, nil
}

// mappingValue returns the mapping stored under key, adding an empty one when
// the key is absent.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			value := node.Content[index+1]
			if value.Kind != yaml.MappingNode {
				*value = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			return value
		}
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}

// setMappingValue replaces the value of key in place, keeping the key's own
// position and any comment attached to it.
func setMappingValue(node *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			value.HeadComment = node.Content[index+1].HeadComment
			value.LineComment = node.Content[index+1].LineComment
			node.Content[index+1] = value
			return
		}
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

// writeFile replaces path atomically so an interrupted write cannot leave a
// half-written configuration behind.
func writeFile(path string, data []byte) error {
	if err := atomicfile.Write(path, data, 0o600, 0o700); err != nil {
		return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot write configuration %s", path)).WithCause(err)
	}
	return nil
}
