//go:build linux || darwin

package main

// What a command can do under the fields that open or close parts of a grant.
// The cases in the contract folder only show the config that comes out.

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/contract"
)

// limitsRun has a project with a hidden folder and a folder of Git in it, and
// another hidden folder beside it.
func limitsRun(t *testing.T) (r *contractRun, project string) {
	r = restrictedRun(t)
	return r, r.project()
}

// project makes the project anew, since a command can change it.
func (r *contractRun) project() string {
	r.t.Helper()
	project := filepath.Join(r.work, "project")
	if err := os.RemoveAll(project); err != nil {
		r.t.Fatal(err)
	}
	for _, file := range []string{".github/a.txt", ".git/config", "sub/.git/config", "src/a.txt"} {
		path := filepath.Join(project, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			r.t.Fatal(err)
		}
		r.write(path, "content\n")
	}
	return project
}

// try runs a script with the project as its first argument and reports whether
// it succeeded.
func (r *contractRun) try(script, project string, fields map[string]any) (bool, contract.Report) {
	r.t.Helper()
	c := r.sh(script)
	c["args"] = append(c["args"].([]string), "sh", project)
	// The run directory is no part of what the command gets.
	c["workingDir"] = "/usr"
	for name, value := range fields {
		c[name] = value
	}
	report := r.run(c)
	if report.Exit == nil || report.Exit.By != contract.ByCommand {
		r.t.Fatalf("the command did not run: %+v\n%s", report.Exit, messages(report))
	}
	return report.Exit.Code == 0, report
}

func TestContract2HiddenPaths(t *testing.T) {
	r, project := limitsRun(t)
	hidden := filepath.Join(project, ".github")
	outside := filepath.Join(r.work, ".secret")
	r.write(outside, "secret\n")
	const read, write = `cat "$1/.github/a.txt"`, `echo x > "$1/.github/new"`
	project2 := []string{project}
	for name, tc := range map[string]struct {
		script string
		fields map[string]any
		want   bool
	}{
		"folder in hiddenReadPaths":        {read, map[string]any{"readPaths": project2, "hiddenReadPaths": []string{hidden}}, true},
		"file in hiddenReadPaths":          {read, map[string]any{"readPaths": project2, "hiddenReadPaths": []string{hidden + "/a.txt"}}, true},
		"hiddenReadPaths does not write":   {write, map[string]any{"readPaths": project2, "hiddenReadPaths": []string{hidden}}, false},
		"allowHiddenBelow reads":           {read, map[string]any{"readPaths": project2, "allowHiddenBelow": project2}, true},
		"allowHiddenBelow writes":          {write, map[string]any{"writePaths": project2, "allowHiddenBelow": project2}, true},
		"allowHiddenBelow is no grant":     {read, map[string]any{"allowHiddenBelow": project2}, false},
		"allowHiddenBelow keeps read-only": {write, map[string]any{"readPaths": project2, "allowHiddenBelow": project2}, false},
		"a hidden write grant":             {write, map[string]any{"writePaths": []string{hidden}, "allowHiddenBelow": project2}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			if ok, report := r.try(tc.script, project, tc.fields); ok != tc.want {
				t.Errorf("succeeded: %v, want %v\n%s%s", ok, tc.want, r.stderr, messages(report))
			}
		})
	}
	t.Run("a hidden path beside the folder", func(t *testing.T) {
		r.t = t
		_, report := r.try("true", project, map[string]any{"readPaths": []string{project, outside}, "allowHiddenBelow": project2})
		if want := (contract.Dropped{Path: outside, Reason: "hidden"}); !slices.Contains(report.Dropped, want) {
			t.Errorf("dropped = %+v", report.Dropped)
		}
	})
}

func TestContract2ProtectedPaths(t *testing.T) {
	r, project := limitsRun(t)
	git, nested := filepath.Join(project, ".git"), filepath.Join(project, "sub", ".git")
	fields := func(name string, paths ...string) map[string]any {
		return map[string]any{"writePaths": []string{project}, "allowHiddenBelow": []string{project}, name: paths}
	}
	for name, tc := range map[string]struct {
		script string
		fields map[string]any
		gap    string
		want   bool
	}{
		"read":              {`cat "$1/.git/config"`, fields("readOnlyPaths", git), "read-only-paths", true},
		"write beside":      {`echo x > "$1/src/new"`, fields("readOnlyPaths", git), "read-only-paths", true},
		"write":             {`echo x > "$1/.git/config"`, fields("readOnlyPaths", git), "read-only-paths", false},
		"create":            {`echo x > "$1/.git/new"`, fields("readOnlyPaths", git), "read-only-paths", false},
		"move":              {`mv "$1/.git" "$1/other"`, fields("readOnlyPaths", git), "read-only-paths", false},
		"hard link":         {`ln "$1/.git/config" "$1/link" && echo x > "$1/link"`, fields("readOnlyPaths", git), "read-only-paths", false},
		"through a parent":  {`mv "$1/sub" "$1/moved" && echo x > "$1/moved/.git/config"`, fields("readOnlyPaths", nested), "read-only-paths", false},
		"replaced":          {`mv "$1/sub" "$1/moved"; mkdir -p "$1/sub/.git" && echo x > "$1/sub/.git/config"`, fields("readOnlyPaths", nested), "read-only-paths", false},
		"write near it":     {`echo x > "$1/sub/new" && mv "$1/sub/new" "$1/src/new2"`, fields("readOnlyPaths", nested), "read-only-paths", true},
		"no grant":          {`grep . /etc/hosts`, map[string]any{"deniedPaths": []string{"/etc/hosts"}}, "denied-paths", false},
		"read denied":       {`grep content "$1/.git/config"`, fields("deniedPaths", git), "denied-paths", false},
		"read denied file":  {`grep content "$1/.git/config"`, fields("deniedPaths", git+"/config"), "denied-paths", false},
		"denied and moved":  {`mv "$1/sub" "$1/moved"; grep content "$1/moved/.git/config"`, fields("deniedPaths", nested), "denied-paths", false},
		"the rest is there": {`grep content "$1/src/a.txt"`, fields("deniedPaths", git), "denied-paths", true},
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			r.project()
			ok, report := r.try(tc.script, project, tc.fields)
			if slices.Contains(report.Isolation.Missing, tc.gap) {
				if !slices.Contains(report.Isolation.Missing, "mount-namespace") {
					t.Errorf("missing = %v", report.Isolation.Missing)
				}
				t.Skip("this host cannot take a part out of a grant, and the record says so")
			}
			if ok != tc.want {
				t.Errorf("succeeded: %v, want %v\n%s%s", ok, tc.want, r.stderr, messages(report))
			}
		})
	}
}

// TestConnectHelper is run by the engine to see whether it can reach a socket.
func TestConnectHelper(t *testing.T) {
	path := os.Getenv("CONTRACT_TEST_SOCKET")
	if path == "" {
		t.Skip("run by TestContract2UnixSockets")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestContract2UnixSockets(t *testing.T) {
	r := restrictedRun(t)
	// The path of a socket has to be short.
	dir, err := os.MkdirTemp("/var/tmp", "se-*")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	listen := func(name string) string {
		path := filepath.Join(dir, name)
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return path
	}
	one, other := listen("one"), listen("other")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reach := func(path string, sockets []string, disableNetwork bool) (bool, contract.Report) {
		c := r.config(self, "-test.run=^TestConnectHelper$")
		c["readPaths"] = []string{self}
		c["env"] = map[string]string{"CONTRACT_TEST_SOCKET": path}
		c["unixSockets"] = sockets
		c["disableNetwork"] = disableNetwork
		report := r.run(c)
		if report.Exit == nil || report.Exit.By != contract.ByCommand {
			t.Fatalf("the command did not run: %+v\n%s", report.Exit, messages(report))
		}
		return report.Exit.Code == 0, report
	}
	for _, offline := range []bool{false, true} {
		if ok, report := reach(one, []string{one}, offline); !ok {
			t.Errorf("offline %v: the socket cannot be reached: %s%s", offline, r.stdout, messages(report))
		}
	}
	if ok, _ := reach(one, []string{}, true); ok {
		t.Error("a socket that is not granted was reached")
	}
	if ok, report := reach(other, []string{one}, true); ok && !slices.Contains(report.Isolation.Missing, "unix-sockets") {
		t.Error("another socket was reached, and the record does not say so")
	}
}

// A host that the proxy refuses is in the report without the audit.
func TestContract2RefusedHost(t *testing.T) {
	r := restrictedRun(t)
	c := r.sh(`exec curl -s -m 5 -o /dev/null "https://refused.example:8443/"`)
	c["proxyEgress"] = true
	c["allowHosts"] = []string{"allowed.example"}
	c["proxyPorts"] = []int{443, 8443}
	report := r.run(c)
	if report.Exit != nil && report.Exit.Code == 127 {
		t.Skip("curl is not installed")
	}
	data, _ := os.ReadFile(r.report)
	if !strings.Contains(string(data), `"type":"proxy-violation"`) || !strings.Contains(string(data), "refused.example:8443") {
		t.Errorf("the refused host is not in the report: %s", data)
	}
	if report.Isolation != nil && slices.Contains(report.Isolation.Missing, "host-filtering") {
		t.Errorf("proxyPorts opened a way around the proxy: %+v", report.Isolation)
	}
}

// A strict run goes ahead without namespaces when the config accepts that, and
// with them as well.
func TestContract2AcceptsNoNamespaces(t *testing.T) {
	r := restrictedRun(t)
	c := r.sh("exit 3")
	c["strict"] = true
	c["disableNetwork"] = true
	c["acceptReduced"] = []string{"user-namespaces", "mount-namespace", "pid-namespace", "ipc-namespace"}
	report := r.run(c)
	r.wantExit(report, contract.ByCommand, 3, 0, false)
	wantIsolation(t, report)
}
