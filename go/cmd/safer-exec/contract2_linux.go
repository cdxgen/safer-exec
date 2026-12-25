// What contract 2 needs on Linux: the report file is checked from inside the
// sandbox, and the gaps of the isolation depend on the kernel.

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// setReportPath remembers the report file, which the inner process checks from
// inside the sandbox.
func setReportPath(path string) {
	reportPath.Report = path
	reportPath.ReportID, _ = identify(path)
	reportPath.ReportDir, _ = identify(filepath.Dir(path))
}

// platformWritable returns the paths that the command can write without a
// grant, and those that the engine grants for it.
func platformWritable(cfg config.ExecConfig) []string {
	writable := append([]string{}, cfg.TmpOverlayPaths...)
	// Full isolation mounts the working directory writable.
	if dir := workingDir(cfg); dir != "" && cfg.ProtectHome != "tmpfs" {
		writable = append(writable, dir)
	}
	if cfg.TraceTempDir != "" {
		writable = append(writable, cfg.TraceTempDir)
	}
	return writable
}

// supervisorStatusFd returns the supervisor's own copy of the status pipe, or
// -1. The command keeps inheriting the original under its number, through the
// inner process, which closes it when it executes the command.
func supervisorStatusFd() int {
	var state innerState
	if json.Unmarshal([]byte(os.Getenv(envInner)), &state) != nil || state.StatusFd <= 2 {
		return -1
	}
	fd, err := unix.FcntlInt(uintptr(state.StatusFd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return -1
	}
	return fd
}

// protectReport fails when the command could write the report file or put
// another file in its place. It runs under the restrictions of the command, so
// that it sees what the command sees, however the sandbox ended up.
func protectReport() error {
	if reportPath.Report == "" {
		return nil
	}
	if id, ok := identify(reportPath.Report); ok && id == reportPath.ReportID {
		fd, err := unix.Open(reportPath.Report, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
			return errors.New("the command could write the report file: the filesystem is not restricted enough on this host")
		}
	}
	dir := filepath.Dir(reportPath.Report)
	if id, ok := identify(dir); ok && id == reportPath.ReportDir {
		probe, err := os.CreateTemp(dir, ".safer-exec-probe-*")
		if err == nil {
			probe.Close()
			os.Remove(probe.Name())
			return errors.New("the command could replace the report file: the filesystem is not restricted enough on this host")
		}
	}
	return nil
}

// beforeExec checks the report file and publishes the isolation record, the
// last things before the command is executed.
func beforeExec(cfg config.ExecConfig) error {
	if !contract2.enabled() {
		return nil
	}
	noteKernelGaps(cfg)
	if err := protectReport(); err != nil {
		return err
	}
	return publishIsolation(cfg)
}

// noteRequested records the settings of cfg that Linux has no means for.
func noteRequested(cfg config.ExecConfig) {
	miss := func(asked bool, name, note string) {
		if asked {
			contract2.miss(name, note)
		}
	}
	miss(cfg.BlockCrypto || cfg.BlockCryptoEntropy, "block-crypto", "blockCrypto and blockCryptoEntropy are not enforced on Linux")
	miss(cfg.StrictFIPS, "strict-fips", "strictFIPS is not checked on Linux")
	miss(len(cfg.TmpOverlayPaths) > 0, "tmp-overlay", "tmpOverlayPaths are not mounted")
	miss(len(cfg.LockFiles) > 0 && !cfg.UseReaper, "lock-files", "lockFiles are taken only with useReaper")
}

// noteReducedGaps records what a run without namespaces lacks.
func noteReducedGaps(cfg config.ExecConfig) {
	contract2.miss("user-namespaces", "user namespaces are unavailable; an AppArmor profile, a kernel setting or the container's seccomp profile can cause this")
	contract2.miss("mount-namespace", "")
	contract2.miss("pid-namespace", "")
	miss := func(asked bool, name string) {
		if asked {
			contract2.miss(name, name+" needs a mount namespace")
		}
	}
	miss(cfg.ProtectSystem == "strict" || cfg.ProtectSystem == "full", "protect-system")
	miss(cfg.ProtectHome == "read-only" || cfg.ProtectHome == "tmpfs", "protect-home")
	miss(cfg.PrivateTmp, "private-tmp")
	miss(cfg.ProcHardening, "proc-hardening")
	miss(cfg.SubmountEnforce, "submount-readonly")
	miss(len(cfg.BindFds) > 0, "bind-fds")
	if cfg.DisableNetwork && cfg.AllowLoopback {
		contract2.miss("network-namespace", "with allowLoopback only TCP connections are stopped")
	}
}

// noteKernelGaps records the network rules that this kernel cannot keep. It
// runs in the inner process.
func noteKernelGaps(cfg config.ExecConfig) {
	ownNetwork := cfg.DisableNetwork && !reducedIsolation
	if _, wildcard := getBindPortsAndWildcard(cfg.AllowListen); !ownNetwork {
		if wildcard && !slices.Contains(cfg.AllowListen, "*") || listensOnAnyAddress(cfg.AllowListen) {
			contract2.miss("listen-address", "Linux cannot limit the address that the command listens on")
		}
		if !wildcard && !cfg.DisableNetwork && landlockABI() < 4 {
			contract2.miss("listen-rules", "the kernel cannot limit listening (it needs Linux 6.7 with Landlock)")
		}
	}
	if landlockABI() < 6 {
		contract2.note("the kernel cannot scope signals and abstract Unix sockets to the sandbox (it needs Linux 6.12)")
	}
}

// execWithSync makes the reaper's child wait until the reaper has let go of the
// status pipe.
type execSync struct{ r, w int }

func newExecSync() execSync {
	var p [2]int
	if statusFd < 0 || unix.Pipe2(p[:], unix.O_CLOEXEC) != nil {
		return execSync{-1, -1}
	}
	return execSync{p[0], p[1]}
}
