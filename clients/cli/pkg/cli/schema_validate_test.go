package cli

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

const maxSchemaValidationDepth = 32

// validateArgsAgainstStrictSchema validates capability arguments recursively against
// the capability's checked-in JSON Schema (Draft 2020-12 / schemars output):
// properties, required, additionalProperties, items, $ref (#/$defs & #/definitions),
// allOf, anyOf, oneOf, const, enum, minimum, and primitive type checks.
func validateArgsAgainstStrictSchema(capName string, args map[string]any, schema map[string]any) error {
	if err := validateValueAgainstSchema(capName, args, schema, schema, 0); err != nil {
		return err
	}
	if slices.Contains([]string{capability.MachineCreateV1}, capName) {
		if _, hasCPU := args["cpu"]; hasCPU {
			return fmt.Errorf("%s: cpu is not a valid ParentShape field", capName)
		}
	}
	return nil
}

func validateValueAgainstSchema(path string, val any, rawSchema any, root map[string]any, depth int) error {
	if depth > maxSchemaValidationDepth {
		return fmt.Errorf("%s: schema validation depth exceeded", path)
	}
	switch s := rawSchema.(type) {
	case bool:
		if !s {
			return fmt.Errorf("%s: value rejected by false schema", path)
		}
		return nil
	case map[string]any:
		return validateObjectSchemaNode(path, val, s, root, depth)
	default:
		return nil
	}
}

func validateObjectSchemaNode(path string, val any, schema map[string]any, root map[string]any, depth int) error {
	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		target, err := resolveJSONPointerRef(root, ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := validateValueAgainstSchema(path, val, target, root, depth+1); err != nil {
			return err
		}
	}

	if allOf, ok := schema["allOf"].([]any); ok {
		for i, sub := range allOf {
			if err := validateValueAgainstSchema(fmt.Sprintf("%s.allOf[%d]", path, i), val, sub, root, depth+1); err != nil {
				return err
			}
		}
	}
	if anyOf, ok := schema["anyOf"].([]any); ok && len(anyOf) > 0 {
		matched := false
		var lastErr error
		for _, sub := range anyOf {
			if err := validateValueAgainstSchema(path, val, sub, root, depth+1); err == nil {
				matched = true
				break
			} else {
				lastErr = err
			}
		}
		if !matched {
			return fmt.Errorf("%s: value did not match anyOf (%w)", path, lastErr)
		}
	}
	if oneOf, ok := schema["oneOf"].([]any); ok && len(oneOf) > 0 {
		matches := 0
		var lastErr error
		for _, sub := range oneOf {
			if err := validateValueAgainstSchema(path, val, sub, root, depth+1); err == nil {
				matches++
			} else {
				lastErr = err
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: value matched %d oneOf schemas, want 1 (%w)", path, matches, lastErr)
		}
	}

	if wantConst, hasConst := schema["const"]; hasConst {
		if !jsonSchemaEqual(val, wantConst) {
			return fmt.Errorf("%s: value %#v != const %#v", path, val, wantConst)
		}
	}
	if enumVals, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enumVals {
			if jsonSchemaEqual(val, e) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value %#v not in enum %v", path, val, enumVals)
		}
	}

	if rawType, hasType := schema["type"]; hasType {
		if err := checkJSONSchemaType(path, val, rawType); err != nil {
			return err
		}
	}
	if minRaw, hasMin := schema["minimum"]; hasMin {
		if minNum, ok := schemaNumber(minRaw); ok {
			if num, isNum := schemaNumber(val); isNum && num < minNum {
				return fmt.Errorf("%s: value %v < minimum %v", path, num, minNum)
			}
		}
	}

	switch typed := val.(type) {
	case map[string]any:
		return validateJSONObjectValue(path, typed, schema, root, depth)
	case []any:
		return validateJSONArrayValue(path, typed, schema, root, depth)
	default:
		return nil
	}
}

func validateJSONObjectValue(path string, obj map[string]any, schema map[string]any, root map[string]any, depth int) error {
	if reqRaw, ok := schema["required"].([]any); ok {
		for _, r := range reqRaw {
			key, _ := r.(string)
			if key == "" {
				continue
			}
			if _, present := obj[key]; !present {
				return fmt.Errorf("%s: missing required field %q", path, key)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	addPropsRaw, hasAddProps := schema["additionalProperties"]
	addPropsBool, addPropsIsBool := addPropsRaw.(bool)

	var unknown []string
	for k, v := range obj {
		if propSchema, defined := props[k]; defined {
			if err := validateValueAgainstSchema(path+"."+k, v, propSchema, root, depth+1); err != nil {
				return err
			}
			continue
		}
		if hasAddProps {
			if addPropsIsBool {
				if !addPropsBool {
					unknown = append(unknown, k)
				}
			} else if err := validateValueAgainstSchema(path+"."+k, v, addPropsRaw, root, depth+1); err != nil {
				return err
			}
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("%s: unknown field(s) rejected by additionalProperties=false: %v", path, unknown)
	}
	return nil
}

func validateJSONArrayValue(path string, arr []any, schema map[string]any, root map[string]any, depth int) error {
	itemSchema, hasItems := schema["items"]
	if !hasItems {
		return nil
	}
	for i, elem := range arr {
		if err := validateValueAgainstSchema(fmt.Sprintf("%s[%d]", path, i), elem, itemSchema, root, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func resolveJSONPointerRef(root map[string]any, ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported non-local $ref %q", ref)
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = root
	for _, rawPart := range parts {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("cannot traverse $ref %q at %q", ref, part)
		}
		next, exists := m[part]
		if !exists {
			return nil, fmt.Errorf("$ref %q not found at %q", ref, part)
		}
		cur = next
	}
	return cur, nil
}

func checkJSONSchemaType(path string, val any, rawType any) error {
	var allowed []string
	switch t := rawType.(type) {
	case string:
		allowed = []string{t}
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				allowed = append(allowed, s)
			}
		}
	case []string:
		allowed = t
	default:
		return nil
	}
	for _, kind := range allowed {
		if valueMatchesSchemaType(val, kind) {
			return nil
		}
	}
	return fmt.Errorf("%s: value %T (%#v) does not match allowed type(s) %v", path, val, val, allowed)
}

func valueMatchesSchemaType(val any, kind string) bool {
	switch kind {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "number":
		_, ok := schemaNumber(val)
		return ok
	case "integer":
		n, ok := schemaNumber(val)
		return ok && !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n
	default:
		return true
	}
}

func schemaNumber(val any) (float64, bool) {
	switch n := val.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint32:
		return float64(n), true
	default:
		return 0, false
	}
}

func jsonSchemaEqual(a, b any) bool {
	if na, okA := schemaNumber(a); okA {
		if nb, okB := schemaNumber(b); okB {
			return na == nb
		}
		return false
	}
	return reflect.DeepEqual(a, b)
}
