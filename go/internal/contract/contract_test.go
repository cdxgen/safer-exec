package contract

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestParseRefuses(t *testing.T) {
	// Each entry is added to an otherwise valid config, and the error has to
	// name the field.
	for text, field := range map[string]string{
		`"bogus":1`:                            "bogus",
		`"Cmd":"x"`:                            "Cmd",
		`"READPATHS":[]`:                       "READPATHS",
		`"cmd":"y"`:                            "cmd",
		`"cmd\u0000":1`:                        "",
		`"readPaths":null`:                     "readPaths",
		`"readPaths":[null]`:                   "readPaths[0]",
		`"env":{"A":null}`:                     "env.A",
		`"env":{"A":"1","A":"2"}`:              "env.A",
		`"env":{"A=B":"1"}`:                    "env",
		`"strict":"true"`:                      "strict",
		`"timeoutMs":1.5`:                      "timeoutMs",
		`"timeoutMs":-1`:                       "timeoutMs",
		`"allowPorts":[70000]`:                 "allowPorts[0]",
		`"lockFiles":[{"path":"/a","mode":1}]`: "lockFiles[0].mode",
		`"lockFiles":[{"Path":"/a"}]`:          "lockFiles[0].Path",
		`"lockFiles":[{"path":"a"}]`:           "lockFiles[0].path",
		`"args":["a\u0000b"]`:                  "args[0]",
		`"args":["\ud800"]`:                    "",
		`"readPaths":["relative"]`:             "readPaths[0]",
		`"writePaths":[""]`:                    "writePaths[0]",
		`"workingDir":"."`:                     "workingDir",
		`"reportFile":"r"`:                     "reportFile",
		`"reportFile":"/r","reportFd":3`:       "reportFile",
		`"reportFd":1`:                         "reportFd",
		`"stdin":"pipe"`:                       "stdin",
		`"protectSystem":"yes"`:                "protectSystem",
		`"protectHome":"ro"`:                   "protectHome",
		`"cryptoProbeMode":"all"`:              "cryptoProbeMode",
		`"acceptReduced":["landlock"]`:         "acceptReduced[0]",
		`"allowExec":["./a"]`:                  "allowExec[0]",
		`"seccompFilters":[{}]`:                "seccompFilters[0]",
		`"inheritStdin":true`:                  "inheritStdin",
		`"configFilePath":"/a"`:                "configFilePath",
		`"hiddenReadPaths":["x"]`:              "hiddenReadPaths[0]",
		`"bindFds":[{"fd":3,"target":"x"}]`:    "bindFds[0].target",
		`"allowURLRules":[{"host":"a","x":1}]`: "allowURLRules[0].x",
		`"allowURLRules":{"host":"a"}`:         "allowURLRules",
	} {
		raw := `{"contract":2,"cmd":"x",` + text + `}`
		c, err := Parse([]byte(raw))
		if err == nil {
			t.Errorf("%s: accepted %+v", text, c)
			continue
		}
		var fieldErr *FieldError
		if field != "" && (!errors.As(err, &fieldErr) || fieldErr.Field != field) {
			t.Errorf("%s: error %q does not name %q", text, err, field)
		}
	}
	for _, raw := range []string{
		"", " ", "[]", "null", `"x"`, "{", `{"contract":2,"cmd":"x"}{}`,
		`{"contract":2,"cmd":"x"} x`, `{"contract":2}`, `{"cmd":"x"}`,
		"{\"contract\":2,\"cmd\":\"\xff\"}",
		`{"contract":2,"cmd":"x","env":` + strings.Repeat("[", 100000),
		`{"contract":2,"cmd":"x"}` + strings.Repeat(" ", MaxConfigBytes),
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("accepted %.80q", raw)
		}
	}
}

func TestSelect(t *testing.T) {
	for raw, want := range map[string]int{
		`{"cmd":"x"}`: 1, `{"contract":1,"cmd":"x","bogus":null}`: 1,
		`{"contract":2}`: 2, `not json`: 1,
	} {
		if sel, err := Select([]byte(raw)); err != nil || sel.Version != want {
			t.Errorf("%s: %+v, %v", raw, sel, err)
		}
	}
	for _, raw := range []string{
		`{"contract":3}`, `{"contract":0}`, `{"contract":"2"}`, `{"contract":2.0}`, `{"contract":null}`,
		`{"Contract":2}`, `{"CONTRACT":1}`, `{"contract":1,"contract":2}`, `{"contract":2,"contract":1}`,
	} {
		if sel, err := Select([]byte(raw)); err == nil || sel.Version != 2 {
			t.Errorf("%s: %+v, %v; want a refusal under contract 2", raw, sel, err)
		}
	}
}

func TestApply(t *testing.T) {
	root := t.TempDir()
	// The temporary directory of some hosts is below a hidden one.
	allow := hiddenPath.MatchString(filepath.ToSlash(root))
	mk := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read, hidden, listed, settings, engine := mk("read"), mk(".hidden"), mk(".listed"), mk(".npmrc"), mk("safer-exec-rt")
	missing := filepath.Join(root, "missing")
	platforms := []string{"linux", "darwin", "openbsd", "windows"}
	if runtime.GOOS == "windows" {
		// The rules of the others do not know a path of Windows.
		platforms = []string{"windows"}
	}
	for _, goos := range platforms {
		t.Run(goos, func(t *testing.T) {
			c := &Config{HiddenReadPaths: []string{listed}}
			c.Cmd = "x"
			c.ReadPaths = []string{read, hidden, listed, missing}
			c.WritePaths = []string{missing}
			c.SettingsPaths = []string{settings, missing}
			c.Env = map[string]string{"LD_PRELOAD": "x", "NODE_OPTIONS": "x", "KEPT": "1"}
			c.AllowHidden = false
			dropped := Apply(c, Host{GOOS: goos, Cwd: root, Executables: []string{engine}, Path: root + string(os.PathListSeparator) + "relative"})
			if allow {
				t.Skip("the temporary directory is hidden")
			}
			for _, want := range []string{root, read, listed, settings} {
				if !slices.Contains(c.ReadPaths, want) {
					t.Errorf("readPaths lack %s: %v", want, c.ReadPaths)
				}
			}
			if slices.Contains(c.ReadPaths, hidden) || slices.Contains(c.ReadPaths, missing) || len(c.WritePaths) != 0 {
				t.Errorf("readPaths %v, writePaths %v", c.ReadPaths, c.WritePaths)
			}
			want := []Dropped{{hidden, "hidden"}, {missing, "missing"}}
			if !slices.Equal(dropped, want) {
				t.Errorf("dropped = %v, want %v", dropped, want)
			}
			if c.WorkingDir != root || c.Env[SandboxEnvVar] != "true" || c.Env["KEPT"] != "1" || c.Env["LD_PRELOAD"] != "" {
				t.Errorf("workingDir %q, env %v", c.WorkingDir, c.Env)
			}
			blocks := slices.Contains(c.BlockExec, engine) && slices.Contains(c.BlockExec, "safer-exec") && slices.Contains(c.BlockExec, "safer-exec-rt")
			if blocks == (goos == "windows") {
				t.Errorf("blockExec = %v", c.BlockExec)
			}
		})
	}
}

func TestApplyNetworkFiles(t *testing.T) {
	if _, err := os.Stat("/etc/hosts"); err != nil {
		t.Skip("no /etc/hosts")
	}
	for _, disabled := range []bool{false, true} {
		c := &Config{}
		c.DisableNetwork = disabled
		Apply(c, Host{GOOS: "linux", Cwd: "/"})
		if slices.Contains(c.ReadPaths, "/etc/hosts") == disabled || slices.Contains(c.ReadPaths, "/") {
			t.Errorf("disableNetwork %v: readPaths = %v", disabled, c.ReadPaths)
		}
	}
}

func TestBelow(t *testing.T) {
	root := t.TempDir()
	inner := filepath.Join(root, "a", "b")
	other := filepath.Join(root, "c")
	for _, dir := range []string{inner, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(inner, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{root, inner, file} {
		if Below(file, []string{other, grant}) != grant {
			t.Errorf("%s is not seen below %s", file, grant)
		}
	}
	if got := Below(file, []string{other, "", filepath.Join(root, "none")}); got != "" {
		t.Errorf("Below = %q", got)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(inner, link); err != nil {
		t.Skipf("no symbolic links: %v", err)
	}
	if Below(file, []string{link}) == "" || Below(filepath.Join(link, "f"), []string{inner}) == "" {
		t.Error("a link hides that the file lies below the grant")
	}
}

func TestReadReport(t *testing.T) {
	const header = `{"report":2,"engine":"1"}` + "\n"
	const isolation = `{"isolation":{"level":"full","missing":[],"notes":[]}}` + "\n"
	const exit = `{"exit":{"by":"command","code":0,"signal":null,"timedOut":false}}` + "\n"
	for _, bad := range []string{"", `{"report":1}` + "\n", header + exit, header + isolation + isolation} {
		if _, err := ReadReport([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// A record that was not written to its end does not count.
	r, err := ReadReport([]byte(header + isolation + strings.TrimSuffix(exit, "\n")))
	if err != nil || r.Exit != nil {
		t.Errorf("%+v, %v", r, err)
	}
	r, err = ReadReport([]byte(header + isolation + exit + `{"message":{"level":"error","text":"late"}}` + "\n"))
	if err != nil || r.Exit == nil || len(r.Messages) != 0 {
		t.Errorf("%+v, %v", r, err)
	}
}
