package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxConfigBytes bounds the size of a config.
const MaxConfigBytes = 16 << 20

// FieldError is a refused config. Field names what is wrong, as a path such as
// "lockFiles[0].path"; it is empty when the config as a whole is.
type FieldError struct {
	Field  string
	Reason string
}

func (e *FieldError) Error() string {
	if e.Field == "" {
		return e.Reason
	}
	return "field " + strconv.Quote(e.Field) + ": " + e.Reason
}

func refuse(field, format string, args ...any) *FieldError {
	return &FieldError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// Selection is what has to be known about a config before the contract that it
// asks for decides how it is read.
type Selection struct {
	// Version is 1 or 2.
	Version int
	// ReportFile and ReportFd name the report channel, where the config names
	// each of them once with a value of the right type. They are used to report
	// a config that is refused.
	ReportFile string
	ReportFd   int
}

// Select returns the contract that the config asks for. A config without the
// field "contract" asks for contract 1, as does text that is no JSON object,
// which contract 1 refuses itself. The error is set when the field is there and
// does not name a contract of this engine; Version is then 2, so that the
// caller fails the way that contract does.
func Select(raw []byte) (Selection, error) {
	s := Selection{Version: 1}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return s, nil
	}
	seen := map[string]int{}
	var refused error
	note := func(err error) {
		s.Version = 2
		if refused == nil {
			refused = err
		}
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			break
		}
		key, _ := t.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			// The config is cut off or broken. What it asked for so far stands.
			if strings.EqualFold(key, "contract") {
				note(refuse("contract", "not a JSON value"))
			}
			break
		}
		seen[key]++
		switch {
		case key == "contract":
			switch text := string(value); {
			case seen[key] > 1:
				note(refuse("contract", "given twice"))
			case text == "1":
			case text == "2":
				s.Version = 2
			default:
				note(refuse("contract", "this engine has the contracts 1 and 2, not %.20s", text))
			}
		case strings.EqualFold(key, "contract"):
			note(refuse(key, `unknown field (the name is "contract")`))
		case key == "reportFile":
			var path string
			if json.Unmarshal(value, &path) == nil && seen[key] == 1 {
				s.ReportFile = path
			} else {
				s.ReportFile = ""
			}
		case key == "reportFd":
			var fd int
			if json.Unmarshal(value, &fd) == nil && seen[key] == 1 {
				s.ReportFd = fd
			} else {
				s.ReportFd = 0
			}
		}
	}
	return s, refused
}

// decodeStrict fills out, a pointer to a struct, from exactly one JSON object.
// Unlike encoding/json it matches names with regard to case and refuses an
// unknown field, a field given twice, null, a value of another type and data
// after the object. Strings must be valid UTF-8 and hold no NUL.
func decodeStrict(raw []byte, out any, omit []string) error {
	if len(raw) > MaxConfigBytes {
		return refuse("", "the config is larger than %d bytes", MaxConfigBytes)
	}
	if !utf8.Valid(raw) {
		return refuse("", "the config is not valid UTF-8")
	}
	if hasLoneSurrogate(raw) {
		return refuse("", "the config holds a \\u escape of half a surrogate pair")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return refuse("", "parsing JSON: %v", err)
	}
	if t != json.Delim('{') {
		return refuse("", "the config is not a JSON object")
	}
	if err := checkObject(dec, reflect.TypeOf(out).Elem(), "", omit); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return refuse("", "data after the JSON object")
	}
	// Every name is now known, unique and spelled exactly, so that
	// encoding/json cannot read the config differently.
	if err := json.Unmarshal(raw, out); err != nil {
		return refuse("", "parsing JSON: %v", err)
	}
	return nil
}

// Fields returns the JSON names of the fields of a struct type, those of
// embedded structs included.
func Fields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" {
			for n, ft := range Fields(f.Type) {
				out[n] = ft
			}
			continue
		}
		if !f.IsExported() || name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}

func member(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// checkObject reads the rest of an object, whose "{" has been read, against the
// struct or map type t.
func checkObject(dec *json.Decoder, t reflect.Type, path string, omit []string) error {
	var fields map[string]reflect.Type
	if t.Kind() == reflect.Struct {
		fields = Fields(t)
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return refuse(path, "parsing JSON: %v", err)
		}
		key, ok := tok.(string)
		if !ok {
			return refuse(path, "parsing JSON: a name is expected")
		}
		at := member(path, key)
		if strings.ContainsRune(key, 0) {
			return refuse(path, "a name holds a NUL")
		}
		var vt reflect.Type
		if fields != nil {
			if vt, ok = fields[key]; !ok || (path == "" && slices.Contains(omit, key)) {
				return refuse(at, "unknown field")
			}
		} else {
			vt = t.Elem()
		}
		if seen[key] {
			return refuse(at, "given twice")
		}
		seen[key] = true
		if err := checkValue(dec, vt, at); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return refuse(path, "parsing JSON: %v", err)
	}
	return nil
}

func checkValue(dec *json.Decoder, t reflect.Type, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return refuse(path, "parsing JSON: %v", err)
	}
	if tok == nil {
		return refuse(path, "null is not allowed; leave the field out")
	}
	switch t.Kind() {
	case reflect.Pointer:
		return refuse(path, "the field has a type that this engine cannot check")
	case reflect.Bool:
		if _, ok := tok.(bool); !ok {
			return refuse(path, "a boolean is expected")
		}
	case reflect.String:
		s, ok := tok.(string)
		if !ok {
			return refuse(path, "a string is expected")
		}
		if strings.ContainsRune(s, 0) {
			return refuse(path, "holds a NUL")
		}
	case reflect.Int, reflect.Int64, reflect.Int32, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, ok := tok.(json.Number)
		if !ok {
			return refuse(path, "a whole number is expected")
		}
		v, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil {
			return refuse(path, "a whole number is expected")
		}
		// No field of the contract has a meaning below zero.
		if v < 0 {
			return refuse(path, "a negative number is not allowed")
		}
		if t.Kind() == reflect.Uint16 && v > math.MaxUint16 {
			return refuse(path, "the number is too large")
		}
	case reflect.Float64:
		n, ok := tok.(json.Number)
		if !ok {
			return refuse(path, "a number is expected")
		}
		v, err := n.Float64()
		if err != nil || v < 0 {
			return refuse(path, "a number of zero or more is expected")
		}
	case reflect.Slice:
		if tok != json.Delim('[') {
			return refuse(path, "an array is expected")
		}
		for i := 0; dec.More(); i++ {
			if err := checkValue(dec, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return refuse(path, "parsing JSON: %v", err)
		}
	case reflect.Struct, reflect.Map:
		if tok != json.Delim('{') {
			return refuse(path, "an object is expected")
		}
		return checkObject(dec, t, path, nil)
	default:
		return refuse(path, "the field has a type that this engine cannot check")
	}
	return nil
}

// hasLoneSurrogate reports whether a string of the JSON text holds a \u escape
// of a surrogate without its other half, which decoding would replace with
// another character.
func hasLoneSurrogate(raw []byte) bool {
	code := func(i int) (uint64, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		return v, err == nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		v, ok := code(i)
		switch {
		case !ok:
			i++ // another escape
		case v >= 0xD800 && v <= 0xDBFF:
			low, ok := code(i + 6)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case v >= 0xDC00 && v <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}
