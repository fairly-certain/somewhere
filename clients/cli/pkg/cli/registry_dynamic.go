package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

type dynamicFlagBinding struct {
	propName string
	flagName string
	kind     string
	strVal   *string
	boolVal  *bool
	intVal   *int64
	floatVal *float64
	arrVal   *[]string
}

var reservedFlagNames = map[string]bool{
	"config":          true,
	"context":         true,
	"backend":         true,
	"output":          true,
	"quiet":           true,
	"non-interactive": true,
	"verbose":         true,
	"no-color":        true,
	"input":           true,
	"key":             true,
	"no-wait":         true,
	"help":            true,
}

func buildDynamicCommand(leafName string, entry contract.CapabilityDescriptor, schema map[string]any, options *globalOptions, daemon daemonPaths) *cobra.Command {
	props := schemaProperties(schema)
	required := schemaRequiredSet(schema)

	var positionals []string
	if entry.Cli != nil && entry.Cli.Positional != nil {
		for _, p := range *entry.Cli.Positional {
			if strings.TrimSpace(p) != "" {
				positionals = append(positionals, p)
			}
		}
	}
	posSet := make(map[string]bool, len(positionals))
	for _, p := range positionals {
		posSet[p] = true
	}

	useParts := []string{leafName}
	for _, p := range positionals {
		if required[p] {
			useParts = append(useParts, "<"+p+">")
		} else {
			useParts = append(useParts, "["+p+"]")
		}
	}

	var longParts []string
	if entry.Summary != "" {
		longParts = append(longParts, entry.Summary)
	}
	if entry.Selection.UseWhen != nil && *entry.Selection.UseWhen != "" {
		longParts = append(longParts, "Use when: "+*entry.Selection.UseWhen)
	}
	if entry.Selection.AvoidWhen != nil && *entry.Selection.AvoidWhen != "" {
		longParts = append(longParts, "Avoid when: "+*entry.Selection.AvoidWhen)
	}
	longParts = append(longParts, fmt.Sprintf("Capability: %s (%s)", entry.Capability, entry.Effect))

	var (
		inputPayload string
		intentKey    string
		noWait       bool
		blueprint    string
		bindings     []dynamicFlagBinding
	)

	var columns []string
	if entry.Cli != nil && entry.Cli.Columns != nil {
		columns = append(columns, *entry.Cli.Columns...)
	}

	cmd := &cobra.Command{
		Use:   strings.Join(useParts, " "),
		Short: cmpOr(entry.Summary, entry.Capability),
		Long:  strings.Join(longParts, "\n\n"),
		Args:  cobra.MaximumNArgs(len(positionals)),
		Annotations: map[string]string{
			skipConfigAnnotation:        "true",
			optionalConfigAnnotation:    "true",
			streamsAnnotation:           "true",
			dynamicCapabilityAnnotation: entry.Capability,
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(blueprint) != "" {
				collected, _ := collectDynamicArguments(cmd, args, inputPayload, positionals, props, bindings)
				return blueprintHookForDynamicStart(cmd.Context(), cmd, options, daemon, blueprint, collected)
			}
			arguments, err := collectDynamicArguments(cmd, args, inputPayload, positionals, props, bindings)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return runDynamicCapability(cmd, options, daemon, entry.Capability, intentKey, noWait, columns, arguments)
		},
	}

	if entry.Capability == capability.WorkStartV1 {
		cmd.Flags().StringVar(&blueprint, "blueprint", "", "Declarative @somewhere/alchemy TypeScript blueprint (e.g. somewhere.env.ts, starter, somewhere-dev)")
	}
	cmd.Flags().StringVar(&inputPayload, "input", "", "Full JSON object payload (inline JSON or @file.json)")
	cmd.Flags().StringVar(&intentKey, "key", "", "Explicit Intent key; repeating it reads the same Operation")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Submit the Intent and print the Operation without waiting")

	usedFlags := make(map[string]bool, len(reservedFlagNames)+len(props)+4)
	for name := range reservedFlagNames {
		usedFlags[name] = true
	}
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		usedFlags[f.Name] = true
	})

	propNames := make([]string, 0, len(props))
	for name := range props {
		if !posSet[name] {
			propNames = append(propNames, name)
		}
	}
	sort.Slice(propNames, func(i, j int) bool {
		ti, tj := propNamePriorityTier(propNames[i]), propNamePriorityTier(propNames[j])
		if ti != tj {
			return ti < tj
		}
		return propNames[i] < propNames[j]
	})

	var requiredLabels []string
	for _, p := range positionals {
		if required[p] {
			requiredLabels = append(requiredLabels, "<"+p+">")
		}
	}
	for _, name := range propNames {
		propSchema, _ := props[name].(map[string]any)
		binding := registerSchemaFlag(cmd, usedFlags, name, propSchema, required[name])
		bindings = append(bindings, binding)
		if required[name] {
			requiredLabels = append(requiredLabels, "--"+binding.flagName)
		}
	}
	if len(requiredLabels) > 0 {
		cmd.Long += "\n\nRequired: " + strings.Join(requiredLabels, ", ")
	}

	return cmd
}

func schemaProperties(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	props, _ := schema["properties"].(map[string]any)
	return props
}

func schemaRequiredSet(schema map[string]any) map[string]bool {
	out := map[string]bool{}
	if schema == nil {
		return out
	}
	raw, _ := schema["required"].([]any)
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func propertyType(prop map[string]any) string {
	if prop == nil {
		return ""
	}
	if t, ok := prop["type"].(string); ok {
		return t
	}
	if arr, ok := prop["type"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && s != "null" {
				return s
			}
		}
	}
	return ""
}

func propertyEnum(prop map[string]any) []string {
	raw, _ := prop["enum"].([]any)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

func propNamePriorityTier(propName string) int {
	if propName != "" && propName[0] != '-' && !strings.ContainsAny(propName, "_=\x00") && !reservedFlagNames[propName] {
		return 0
	}
	raw := strings.ReplaceAll(propName, "_", "-")
	if raw != "" && raw[0] != '-' && !strings.ContainsAny(raw, "=\x00") {
		return 1
	}
	return 2
}

func allocateSchemaFlagName(used map[string]bool, propName string, jsonSuffix bool) string {
	name := strings.ReplaceAll(propName, "_", "-")
	name = strings.ReplaceAll(name, "=", "-")
	name = strings.ReplaceAll(name, "\x00", "-")
	name = strings.TrimLeft(name, "-")
	if name == "" {
		name = "prop"
	}
	if reservedFlagNames[name] {
		name = "arg-" + name
	}
	if jsonSuffix {
		name += "-json"
		if reservedFlagNames[name] {
			name = "arg-" + name
		}
	}
	if !used[name] {
		used[name] = true
		return name
	}
	if !strings.HasPrefix(name, "arg-") {
		if cand := "arg-" + name; !used[cand] {
			used[cand] = true
			return cand
		}
	}
	for k := 2; ; k++ {
		cand := fmt.Sprintf("%s-%d", name, k)
		if !used[cand] {
			used[cand] = true
			return cand
		}
	}
}

func registerSchemaFlag(cmd *cobra.Command, usedFlags map[string]bool, propName string, prop map[string]any, isRequired bool) dynamicFlagBinding {
	desc, _ := prop["description"].(string)
	enumVals := propertyEnum(prop)
	if len(enumVals) > 0 {
		suffix := "allowed: " + strings.Join(enumVals, ", ")
		if desc == "" {
			desc = suffix
		} else {
			desc += " (" + suffix + ")"
		}
	}
	appendRequired := func(d string) string {
		if !isRequired {
			return d
		}
		if d == "" {
			return "[required]"
		}
		return d + " [required]"
	}

	pType := propertyType(prop)

	switch pType {
	case "boolean":
		flagName := allocateSchemaFlagName(usedFlags, propName, false)
		v := new(bool)
		cmd.Flags().BoolVar(v, flagName, false, appendRequired(desc))
		return dynamicFlagBinding{propName: propName, flagName: flagName, kind: "bool", boolVal: v}
	case "integer":
		flagName := allocateSchemaFlagName(usedFlags, propName, false)
		v := new(int64)
		cmd.Flags().Int64Var(v, flagName, 0, appendRequired(desc))
		return dynamicFlagBinding{propName: propName, flagName: flagName, kind: "int", intVal: v}
	case "number":
		flagName := allocateSchemaFlagName(usedFlags, propName, false)
		v := new(float64)
		cmd.Flags().Float64Var(v, flagName, 0, appendRequired(desc))
		return dynamicFlagBinding{propName: propName, flagName: flagName, kind: "float", floatVal: v}
	case "string":
		flagName := allocateSchemaFlagName(usedFlags, propName, false)
		v := new(string)
		cmd.Flags().StringVar(v, flagName, "", appendRequired(desc))
		if len(enumVals) > 0 {
			vals := append([]string(nil), enumVals...)
			_ = cmd.RegisterFlagCompletionFunc(flagName, func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
				return vals, cobra.ShellCompDirectiveNoFileComp
			})
		}
		return dynamicFlagBinding{propName: propName, flagName: flagName, kind: "string", strVal: v}
	case "array":
		items, _ := prop["items"].(map[string]any)
		itemType := propertyType(items)
		switch itemType {
		case "string", "integer", "number", "boolean":
			flagName := allocateSchemaFlagName(usedFlags, propName, false)
			v := new([]string)
			cmd.Flags().StringArrayVar(v, flagName, nil, appendRequired(desc))
			return dynamicFlagBinding{propName: propName, flagName: flagName, kind: "array-" + itemType, arrVal: v}
		}
	}

	jsonFlag := allocateSchemaFlagName(usedFlags, propName, true)
	v := new(string)
	if desc == "" {
		desc = "JSON value for " + propName
	} else {
		desc += " (JSON)"
	}
	cmd.Flags().StringVar(v, jsonFlag, "", appendRequired(desc))
	return dynamicFlagBinding{propName: propName, flagName: jsonFlag, kind: "json", strVal: v}
}

func collectDynamicArguments(cmd *cobra.Command, args []string, inputPayload string, positionals []string, props map[string]any, bindings []dynamicFlagBinding) (map[string]any, error) {
	arguments := map[string]any{}
	if inputPayload != "" {
		loaded, err := loadJSONObjectInput(inputPayload)
		if err != nil {
			return nil, err
		}
		maps.Copy(arguments, loaded)
	}

	for i, raw := range args {
		if i >= len(positionals) {
			break
		}
		name := positionals[i]
		propSchema, _ := props[name].(map[string]any)
		val, err := parseScalarValue(name, propertyType(propSchema), raw)
		if err != nil {
			return nil, err
		}
		arguments[name] = val
	}

	for _, b := range bindings {
		if !cmd.Flags().Changed(b.flagName) {
			continue
		}
		val, err := decodeFlagBinding(b)
		if err != nil {
			return nil, err
		}
		arguments[b.propName] = val
	}

	return arguments, nil
}

func loadJSONObjectInput(spec string) (map[string]any, error) {
	var raw []byte
	if path, ok := strings.CutPrefix(spec, "@"); ok {
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, clierror.New("SW_INPUT_READ", "cannot read --input file "+path).WithCause(err)
		}
		raw = data
	} else {
		raw = []byte(spec)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return nil, clierror.New("SW_INPUT_INVALID", "--input must be a JSON object").WithCause(err)
	}
	return out, nil
}

func parseScalarValue(name, schemaType, raw string) (any, error) {
	switch schemaType {
	case "integer":
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("%s expects an integer, got %q", name, raw))
		}
		return n, nil
	case "number":
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("%s expects a number, got %q", name, raw))
		}
		return n, nil
	case "boolean":
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("%s expects a boolean, got %q", name, raw))
		}
		return b, nil
	default:
		return raw, nil
	}
}

func decodeFlagBinding(b dynamicFlagBinding) (any, error) {
	switch b.kind {
	case "string":
		return *b.strVal, nil
	case "bool":
		return *b.boolVal, nil
	case "int":
		return *b.intVal, nil
	case "float":
		return *b.floatVal, nil
	case "array-string":
		return append([]string(nil), (*b.arrVal)...), nil
	case "array-integer":
		out := make([]int64, 0, len(*b.arrVal))
		for _, item := range *b.arrVal {
			n, err := strconv.ParseInt(item, 10, 64)
			if err != nil {
				return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("--%s expects integer items, got %q", b.flagName, item))
			}
			out = append(out, n)
		}
		return out, nil
	case "array-number":
		out := make([]float64, 0, len(*b.arrVal))
		for _, item := range *b.arrVal {
			n, err := strconv.ParseFloat(item, 64)
			if err != nil {
				return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("--%s expects numeric items, got %q", b.flagName, item))
			}
			out = append(out, n)
		}
		return out, nil
	case "array-boolean":
		out := make([]bool, 0, len(*b.arrVal))
		for _, item := range *b.arrVal {
			v, err := strconv.ParseBool(item)
			if err != nil {
				return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("--%s expects boolean items, got %q", b.flagName, item))
			}
			out = append(out, v)
		}
		return out, nil
	case "json":
		var v any
		if err := json.Unmarshal([]byte(*b.strVal), &v); err != nil {
			return nil, clierror.New("SW_ARGUMENT_INVALID", fmt.Sprintf("--%s must be valid JSON", b.flagName)).WithCause(err)
		}
		return v, nil
	default:
		return nil, fmt.Errorf("unsupported flag binding kind %q", b.kind)
	}
}
