package contract

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"testing"
)

type schemaNode struct {
	Type                 string                 `json:"type"`
	Properties           map[string]*schemaNode `json:"properties"`
	Items                *schemaNode            `json:"items"`
	AdditionalProperties json.RawMessage        `json:"additionalProperties"`
	Enum                 []string               `json:"enum"`
}

func jsonType(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Struct, reflect.Map:
		return "object"
	case reflect.Slice:
		return "array"
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Float32, reflect.Float64:
		return "number"
	}
	return "integer"
}

// matches checks that node describes exactly what the engine decodes into t.
func matches(t *testing.T, path string, typ reflect.Type, node *schemaNode, omit []string) {
	t.Helper()
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if node == nil {
		t.Errorf("%s: not in the schema", path)
		return
	}
	if node.Type != jsonType(typ) {
		t.Errorf("%s: type %q in the schema, %q in the engine", path, node.Type, jsonType(typ))
		return
	}
	switch typ.Kind() {
	case reflect.Slice:
		matches(t, path+"[]", typ.Elem(), node.Items, nil)
	case reflect.Map:
		var values schemaNode
		if err := json.Unmarshal(node.AdditionalProperties, &values); err != nil {
			t.Errorf("%s: %v", path, err)
			return
		}
		matches(t, path+".*", typ.Elem(), &values, nil)
	case reflect.Struct:
		if string(node.AdditionalProperties) != "false" {
			t.Errorf("%s: the schema allows unknown fields", path)
		}
		fields := Fields(typ)
		for _, name := range omit {
			delete(fields, name)
		}
		got, want := slices.Sorted(maps.Keys(node.Properties)), slices.Sorted(maps.Keys(fields))
		if !slices.Equal(got, want) {
			t.Errorf("%s: the schema has %v, the engine %v", path, got, want)
		}
		for name, field := range fields {
			matches(t, path+"."+name, field, node.Properties[name], nil)
		}
	}
}

func TestSchemaMatchesConfig(t *testing.T) {
	data, err := os.ReadFile("../../../contract/config.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var root schemaNode
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	// contract is a constant in the schema.
	matches(t, "config", reflect.TypeOf(Config{}), &root, engineOnly)
	for name, want := range map[string][]string{
		"stdin": StdinModes, "protectSystem": ProtectSystem, "protectHome": ProtectHome, "cryptoProbeMode": CryptoProbeMode,
	} {
		if got := root.Properties[name].Enum; !slices.Equal(got, want) {
			t.Errorf("%s: %v in the schema, %v in the engine", name, got, want)
		}
	}
	if got := root.Properties["acceptReduced"].Items.Enum; !slices.Equal(got, Acceptable) {
		t.Errorf("acceptReduced: %v in the schema, %v in the engine", got, Acceptable)
	}
}
