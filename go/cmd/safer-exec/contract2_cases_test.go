package main

// The cases and reports in the contract folder are what a client can rely on.
// The same files are run by the tests of the npm package.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/contract"
)

const contractDir = "../../../contract"

type contractCase struct {
	Name       string                     `json:"name"`
	Platform   string                     `json:"platform"`
	Config     json.RawMessage            `json:"config"`
	ConfigText string                     `json:"configText"`
	Error      *struct{ Field string }    `json:"error"`
	Effective  map[string]any             `json:"effective"`
	Lacks      map[string]json.RawMessage `json:"lacks"`
}

// holds reports whether got has what want asks for: an equal value, every
// element of a list, or every member of an object.
func holds(got, want any) bool {
	switch w := want.(type) {
	case []any:
		g, ok := got.([]any)
		if !ok || len(w) == 0 && len(g) != 0 {
			return false
		}
		for _, v := range w {
			if !slices.ContainsFunc(g, func(e any) bool { return holds(e, v) }) {
				return false
			}
		}
		return true
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for name, v := range w {
			if !holds(g[name], v) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(got, want)
}

// expand replaces the placeholders of a case. The values are escaped for the
// JSON string that they are in.
func expand(text, dir, work string) string {
	quote := func(s string) string {
		data, _ := json.Marshal(s)
		return string(data[1 : len(data)-1])
	}
	return strings.NewReplacer("${dir}", quote(dir), "${work}", quote(work)).Replace(text)
}

func TestContractCases(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(contractDir, "cases", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".json"), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			r := newContractRun(t)
			dir := filepath.Dir(r.work)
			r.write(filepath.Join(dir, "file"), "x")
			r.write(filepath.Join(dir, ".hidden"), "x")
			r.write(filepath.Join(dir, "report"), "")
			if err := os.Mkdir(filepath.Join(dir, "out"), 0o700); err != nil {
				t.Fatal(err)
			}
			r.write(filepath.Join(dir, "out", "report"), "")
			var c contractCase
			if err := json.Unmarshal([]byte(expand(string(data), dir, r.work)), &c); err != nil {
				t.Fatal(err)
			}
			if c.Platform != "any" && c.Platform != runtime.GOOS {
				t.Skipf("for %s", c.Platform)
			}
			text := c.ConfigText
			if text == "" {
				text = string(c.Config)
			} else {
				// configText is itself a JSON string, so its values were
				// escaped once for the case file.
				var raw struct{ ConfigText string }
				if err := json.Unmarshal(data, &raw); err != nil {
					t.Fatal(err)
				}
				text = expand(raw.ConfigText, dir, r.work)
			}
			r.write(r.configFile, text)
			r.exec("--check-config", "--config-file="+r.configFile)
			if c.Error != nil {
				if r.code != contract.EngineFailureCode || r.stdout != "" || !strings.Contains(r.stderr, "invalid config") {
					t.Fatalf("%s: exit %d, stdout %q, stderr %q", c.Name, r.code, r.stdout, r.stderr)
				}
				if c.Error.Field != "" && !strings.Contains(r.stderr, `field "`+c.Error.Field+`"`) {
					t.Errorf("%s: the error does not name %s: %s", c.Name, c.Error.Field, r.stderr)
				}
				return
			}
			if r.code != 0 {
				t.Fatalf("%s: exit %d: %s", c.Name, r.code, r.stderr)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
				t.Fatal(err)
			}
			for name, want := range c.Effective {
				if !holds(got[name], want) {
					t.Errorf("%s: %s = %v, want %v", c.Name, name, got[name], want)
				}
			}
			for name, raw := range c.Lacks {
				var absent []any
				if err := json.Unmarshal(raw, &absent); err != nil {
					t.Fatal(err)
				}
				for _, v := range absent {
					present := false
					switch g := got[name].(type) {
					case []any:
						present = slices.Contains(g, v)
					case map[string]any:
						_, present = g[v.(string)]
					}
					if present {
						t.Errorf("%s: %s holds %v", c.Name, name, v)
					}
				}
			}
		})
	}
}

func TestContractReports(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(contractDir, "reports", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no reports: %v", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".jsonl"), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := os.ReadFile(strings.TrimSuffix(file, "l"))
			if err != nil {
				t.Fatal(err)
			}
			var want struct {
				Error   bool               `json:"error"`
				Level   *string            `json:"level"`
				Missing []string           `json:"missing"`
				Dropped []contract.Dropped `json:"dropped"`
				Exit    *contract.Exit     `json:"exit"`
			}
			if err := json.Unmarshal(expected, &want); err != nil {
				t.Fatal(err)
			}
			got, err := contract.ReadReport(data)
			if want.Error {
				if err == nil {
					t.Errorf("accepted: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var level *string
			missing := []string{}
			if got.Isolation != nil {
				level, missing = &got.Isolation.Level, got.Isolation.Missing
			}
			dropped := append([]contract.Dropped{}, got.Dropped...)
			if !reflect.DeepEqual(level, want.Level) || !slices.Equal(missing, want.Missing) ||
				!slices.Equal(dropped, want.Dropped) || !reflect.DeepEqual(got.Exit, want.Exit) {
				t.Errorf("read %+v (isolation %+v, exit %+v), want %s", got, got.Isolation, got.Exit, expected)
			}
		})
	}
}
