//go:build linux

// Delegated cgroups for resource limits, and the report of limits a run hit.
//
// The kernel hands controllers to child cgroups only where the parent lists
// them in cgroup.subtree_control, and refuses to list them while the parent
// itself holds processes (except in the root cgroup). The cgroup of an
// ordinary login session or service holds processes, so no limit can be
// written below it. There the engine asks systemd for a scope of its own.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// envCgroupParent tells the inner process which cgroup to create its own in.
const envCgroupParent = "SAFER_EXEC_CGROUP_PARENT"

// cgroupParent is the cgroup v2 directory in which the sandbox's cgroup is
// created when it is not the engine's own cgroup.
var cgroupParent string

// scopeTimeout bounds the request to systemd and the wait for the move.
const scopeTimeout = 5 * time.Second

// sandboxCgroupParent returns the directory that holds the sandbox's cgroup,
// or "" without cgroup v2.
func sandboxCgroupParent() string {
	if cgroupParent != "" {
		return cgroupParent
	}
	return ownCgroupDir()
}

// limitControllers lists the cgroup controllers the configured limits need.
func limitControllers(cfg config.ExecConfig) []string {
	var controllers []string
	if cfg.MaxCPUCores > 0 {
		controllers = append(controllers, "cpu")
	}
	if cfg.MaxMemoryMB > 0 {
		controllers = append(controllers, "memory")
	}
	if cfg.MaxProcesses > 0 {
		controllers = append(controllers, "pids")
	}
	if cfg.MaxReadIOPS > 0 || cfg.MaxWriteIOPS > 0 || cfg.MaxReadBps > 0 || cfg.MaxWriteBps > 0 {
		controllers = append(controllers, "io")
	}
	return controllers
}

// missingControllers returns those of the needed controllers that dir does
// not hand to its children.
func missingControllers(dir string, needed []string) []string {
	data, _ := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control"))
	enabled := strings.Fields(string(data))
	var missing []string
	for _, c := range needed {
		if !slices.Contains(enabled, c) {
			missing = append(missing, c)
		}
	}
	return missing
}

// prepareLimits makes sure that the sandbox's cgroup is created where the
// configured limits can be applied. If the engine's own cgroup does not hand
// out the controllers, the engine moves to a delegated systemd scope. A
// failure is an error in strict mode; otherwise it is a warning, and the inner
// process applies the limits it can.
func prepareLimits(cfg config.ExecConfig) error {
	needed := limitControllers(cfg)
	if len(needed) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err != nil {
		return nil // cgroup v1, or none: setupCgroup decides
	}
	usable := func(dir string) bool {
		return dir != "" && unix.Access(dir, unix.W_OK) == nil && len(missingControllers(dir, needed)) == 0
	}
	if usable(sandboxCgroupParent()) {
		return nil
	}
	scope, err := enterDelegatedScope()
	if err == nil {
		cgroupParent = scope
		if missing := missingControllers(scope, needed); len(missing) > 0 {
			err = fmt.Errorf("systemd does not delegate these cgroup controllers to this user: %s", strings.Join(missing, ", "))
		}
	}
	if err == nil {
		return nil
	}
	if cfg.Strict {
		return fmt.Errorf("resource limits cannot be applied: %w", err)
	}
	contract2.miss("resource-limits", err.Error())
	warnf("resource limits cannot be fully applied: %v", err)
	return nil
}

// enterDelegatedScope moves this process to a new systemd scope with delegated
// controllers and returns the scope's directory. The engine goes to a child
// cgroup of the scope, because a cgroup with processes of its own cannot hand
// out controllers. systemd removes the scope when the engine and the sandbox
// have ended.
func enterDelegatedScope() (string, error) {
	unit := newCgroupName() + ".scope"
	if err := requestScope(unit); err != nil {
		return "", err
	}
	// The reply only confirms that the job was queued.
	scope := ""
	for deadline := time.Now().Add(scopeTimeout); ; time.Sleep(time.Millisecond) {
		if dir := ownCgroupDir(); filepath.Base(dir) == unit {
			scope = dir
			break
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("systemd did not move the engine to %s", unit)
		}
	}
	engine := filepath.Join(scope, "engine")
	if err := os.Mkdir(engine, 0o755); err != nil {
		return "", fmt.Errorf("the systemd scope is not delegated: %w", err)
	}
	if err := writeCgroupFile(engine, "cgroup.procs", strconv.Itoa(os.Getpid())); err != nil {
		return "", err
	}
	available, err := os.ReadFile(filepath.Join(scope, "cgroup.controllers"))
	if err != nil {
		return "", err
	}
	for _, c := range strings.Fields(string(available)) {
		// One at a time, so that one refused controller does not cost the
		// others. The caller checks for those it needs.
		_ = writeCgroupFile(scope, "cgroup.subtree_control", "+"+c)
	}
	return scope, nil
}

// requestScope asks the service manager over D-Bus to start a delegated scope
// that holds this process: the user's own manager, or for root the system's.
func requestScope(unit string) error {
	busctl := lookTrustedTool("busctl")
	if busctl == "" {
		return errors.New("the engine's cgroup does not hand out the controllers, and there is no systemd (busctl) to ask for a delegated one")
	}
	uid := os.Getuid()
	socket, manager := "/run/dbus/system_bus_socket", "--system"
	if uid != 0 {
		socket, manager = fmt.Sprintf("/run/user/%d/bus", uid), "--user"
	}
	if err := checkBusNamespace(socket); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), scopeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, busctl, manager, "--quiet", "call",
		"org.freedesktop.systemd1", "/org/freedesktop/systemd1",
		"org.freedesktop.systemd1.Manager", "StartTransientUnit",
		"ssa(sv)a(sa(sv))", unit, "fail",
		"4",
		"Description", "s", "safer-exec sandbox",
		"PIDs", "au", "1", strconv.Itoa(os.Getpid()),
		"Delegate", "b", "true",
		// Do not keep the unit after a process was killed at its memory limit.
		"CollectMode", "s", "inactive-or-failed",
		"0")
	// The bus address is fixed, and not taken from the environment.
	cmd.Env = []string{"LC_ALL=C", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid)}
	if out, err := cmd.CombinedOutput(); err != nil {
		if detail, _, _ := bytes.Cut(bytes.TrimSpace(out), []byte{'\n'}); len(detail) > 0 {
			return fmt.Errorf("systemd refused a delegated scope: %s", detail)
		}
		return fmt.Errorf("systemd refused a delegated scope: %w", err)
	}
	return nil
}

// checkBusNamespace verifies that the process behind a D-Bus socket shares
// this process's PID namespace. In a container that has the host's bus mounted,
// systemd would take the engine's PID for that of an unrelated host process.
func checkBusNamespace(socket string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: socket}); err != nil {
		return fmt.Errorf("the engine's cgroup does not hand out the controllers, and systemd cannot be asked for a delegated one: %s: %w", socket, err)
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return err
	}
	// The kernel reports PID 0 for a peer outside this PID namespace.
	if peer.Pid == 0 {
		return fmt.Errorf("the D-Bus at %s belongs to another PID namespace", socket)
	}
	return nil
}

// checkCgroupGrants warns, and under strict mode refuses the run, when a
// writable path of a run with limits reaches the cgroup file system: a command
// that can write there can raise its limits or move to another cgroup.
func checkCgroupGrants(cfg config.ExecConfig) error {
	if len(limitControllers(cfg)) == 0 {
		return nil
	}
	root := resolvePath(cgroupV2Root)
	// Full isolation mounts the working directory writable.
	for _, path := range append([]string{workingDir(cfg)}, cfg.WritePaths...) {
		if path == "" {
			continue
		}
		real := resolvePath(absolutePath(path))
		if !withinAny(real, []string{root}) && !withinAny(root, []string{real}) {
			continue
		}
		reason := fmt.Sprintf("the writable path %s reaches %s, where the command can raise its own limits", path, cgroupV2Root)
		if cfg.Strict {
			return fmt.Errorf("resource limits cannot be enforced: %s", reason)
		}
		contract2.miss("resource-limits", "the limits can be lifted: "+reason)
		warnf("resource limits can be lifted: %s", reason)
		return nil
	}
	return nil
}

// writeCgroupFile writes a value to an existing cgroup file.
func writeCgroupFile(dir, file, value string) error {
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		controller, _, _ := strings.Cut(file, ".")
		return fmt.Errorf("%s does not exist: the %s controller is not enabled for %s", file, controller, dir)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	return errors.Join(err, f.Close())
}

// cgroupEvent returns a counter from a cgroup's flat-keyed event file.
func cgroupEvent(dir, file, key string) int {
	data, _ := os.ReadFile(filepath.Join(dir, file))
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, key+" "); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(value))
			return n
		}
	}
	return 0
}

// cgroupCounter returns the number in a cgroup file that holds only one.
func cgroupCounter(dir, file string) int {
	data, _ := os.ReadFile(filepath.Join(dir, file))
	n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	return n
}

// reportLimitEvents warns about the limits that the processes in the cgroup
// directories ran into. The exit code alone does not tell a kill at the memory
// limit from any other SIGKILL, and a command can outlive its killed child.
func reportLimitEvents(cfg config.ExecConfig, dirs []string) {
	killed, refused, reached := 0, 0, 0
	for _, dir := range dirs {
		// The kill counters also count a kill that a parent cgroup or the host
		// called for. These count the times this cgroup was out of memory
		// (cgroup v2) or a charge ran into its limit (v1, where a limit on
		// memory and swap together is counted on its own).
		reached += cgroupEvent(dir, "memory.events", "oom") +
			cgroupCounter(dir, "memory.failcnt") + cgroupCounter(dir, "memory.memsw.failcnt")
		// The kill counter is in memory.events with cgroup v2 and in
		// memory.oom_control with v1.
		killed += cgroupEvent(dir, "memory.events", "oom_kill") + cgroupEvent(dir, "memory.oom_control", "oom_kill")
		refused += cgroupEvent(dir, "pids.events", "max")
	}
	switch {
	case cfg.MaxMemoryMB <= 0 || killed == 0:
	case reached > 0:
		warnf("memory limit of %d MB reached: the kernel killed %d process(es) of the command", cfg.MaxMemoryMB, killed)
	default:
		warnf("the kernel killed %d process(es) of the command for lack of memory: a parent cgroup or the host ran out, not the limit of %d MB", killed, cfg.MaxMemoryMB)
	}
	if cfg.MaxProcesses > 0 && refused > 0 {
		warnf("process limit of %d reached: the kernel refused to start %d process(es) of the command", cfg.MaxProcesses, refused)
	}
}
