//go:build interop

// Package interop's harness test runs end-to-end live tests against an
// upstream Python rnsd + LXMF stack on localhost. Spawns:
//
//  1. Python rnsd as a TCPServerInterface on a free local port
//  2. fwdsvc binary connected to that rnsd via TCPClientInterface
//  3. Each Python case script in ./cases/ as a separate subprocess
//
// All traffic stays on loopback — no chicagonomad, no operator interference.
//
// Run with:
//
//	go test -tags=interop -v ./tests/interop/... -run TestHarness
//
// Skipped automatically when prerequisites aren't installed (rnsd /
// python / RNS / LXMF). See tests/interop/README.md for setup.
package interop

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fwdsvcDeliveryRe extracts the delivery destination hash from fwdsvc's
// startup log line, e.g.
//
//	fwdsvc 2026/05/10 07:35:16.483190 delivery destination : e00caf0c...
var fwdsvcDeliveryRe = regexp.MustCompile(`delivery destination\s*:\s*([0-9a-f]{32})`)

// caseTimeout bounds each Python case. Generous because LXMF with a fresh
// identity can take ~10s to announce + handshake even on loopback — and
// since RNS 1.6 that announce waits on a SPEC §4.7 destination stamp
// ground to 25 bits in Python, measured at ~1-70s per destination. The
// cases wait for their own stamps first (_common.wait_for_own_announces,
// bounded by INTEROP_STAMP_TIMEOUT, 240s) and only then start their own
// args.timeout clock, so this must cover both.
const caseTimeout = 6 * time.Minute

func TestHarness(t *testing.T) {
	requireExe(t, "rnsd")
	pyExe := requireExe(t, "python")
	requirePyImport(t, pyExe, "RNS", "LXMF")
	fwdsvcBin := requireFwdsvc(t)

	// One rnsd shared across cases (cheap), but a fresh fwdsvc per case
	// so each case starts with empty roster + history. Without per-case
	// fwdsvc isolation, an early case's /join leaks into a later case's
	// /users assertion.
	port, err := pickFreePort()
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	t.Logf("harness using localhost TCP port %d", port)

	rnsdDir := t.TempDir()
	writeRnsdConfig(t, rnsdDir, port)
	rnsdCancel := spawnRnsd(t, rnsdDir)
	defer rnsdCancel()

	if err := waitForListen("127.0.0.1", port, 15*time.Second); err != nil {
		t.Fatalf("rnsd never started listening on :%d: %v", port, err)
	}

	cases := discoverCases(t)
	if len(cases) == 0 {
		t.Fatal("no Python case scripts found under tests/interop/cases/")
	}
	for _, c := range cases {
		name := strings.TrimSuffix(filepath.Base(c), ".py")
		t.Run(name, func(t *testing.T) {
			spec := loadCaseSpec(t, c)
			casePort := port
			if spec.LaxRnsd {
				casePort = spawnLaxRnsd(t, pyExe)
			}
			fwdsvcDir := t.TempDir()
			maybePreloadState(t, c, fwdsvcDir)
			cfgPath := writeFwdsvcConfig(t, fwdsvcDir, casePort, spec.ServiceTOML)
			fwdsvcCancel, deliveryHash, fwdsvcLog := spawnFwdsvc(t, fwdsvcBin, cfgPath, fwdsvcDir)
			defer fwdsvcCancel()
			t.Logf("fwdsvc delivery hash = %s", deliveryHash)
			out := runCase(t, pyExe, c, casePort, deliveryHash, fwdsvcDir)
			checkExpectedFwdsvcLog(t, out, fwdsvcLog)
		})
	}
}

// caseSpec is the optional per-case sidecar cases/<name>.harness.json.
// Absent, a case runs against the shared rnsd and the stock fwdsvc
// config, as every case did before RNS 1.6.
type caseSpec struct {
	// LaxRnsd gives the case its own rnsd with stamp enforcement OFF
	// (rnsd_lax.py) instead of the shared, enforcing one.
	//
	// A case that sends deliberately unstamped traffic needs this to
	// test fwdsvc at all. RNS 1.6.2's rnsd enforces SPEC §4.7 announce
	// stamps itself and drops an unstamped announce at ingress, so
	// against the shared rnsd fwdsvc would never see it, and a
	// "fwdsvc ignored the unstamped peer" assertion would pass however
	// fwdsvc behaved. rnsd's config can only switch enforcement ON
	// (RNS/Reticulum.py's [stamps] enforce_stamps honours only True),
	// hence a wrapper rather than a config key. Pair it with an
	// [expect-fwdsvc-log] line so the case proves the traffic reached
	// fwdsvc and was refused there.
	LaxRnsd bool `json:"lax_rnsd"`

	// ServiceTOML is extra lines appended to fwdsvc's [service] table,
	// e.g. "inbound_stamp_cost = 8".
	ServiceTOML string `json:"service_toml"`
}

// loadCaseSpec reads cases/<name>.harness.json when it exists.
func loadCaseSpec(t *testing.T, casePath string) caseSpec {
	t.Helper()
	var spec caseSpec
	p := strings.TrimSuffix(casePath, ".py") + ".harness.json"
	b, err := os.ReadFile(p)
	if err != nil {
		if !os.IsNotExist(err) {
			t.Fatalf("read %s: %v", p, err)
		}
		return spec
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	return spec
}

// spawnLaxRnsd starts a case-private, non-enforcing rnsd and returns
// its port. Stopped when the subtest ends.
func spawnLaxRnsd(t *testing.T, py string) int {
	t.Helper()
	port, err := pickFreePort()
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	dir := t.TempDir()
	writeRnsdConfig(t, dir, port)
	wrapper := filepath.Join(repoRoot(t), "tests", "interop", "rnsd_lax.py")
	cancel := spawnRnsdCmd(t, dir, py, wrapper)
	t.Cleanup(cancel)
	if err := waitForListen("127.0.0.1", port, 15*time.Second); err != nil {
		t.Fatalf("lax rnsd never started listening on :%d: %v", port, err)
	}
	t.Logf("case uses its own non-enforcing rnsd on port %d", port)
	return port
}

// expectLogPrefix marks a line of case output as a regexp that fwdsvc's
// own output must match once the case has passed.
//
// A negative assertion ("this message was NOT forwarded", "this link
// did NOT come up") passes just as well when the traffic never reached
// fwdsvc. The case can see only its side, so it names the line fwdsvc
// must have logged on refusing it, and the harness, which holds
// fwdsvc's output, checks it.
const expectLogPrefix = "[expect-fwdsvc-log] "

func checkExpectedFwdsvcLog(t *testing.T, caseOut string, fwdsvcLog func() string) {
	t.Helper()
	for _, line := range strings.Split(caseOut, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, expectLogPrefix) {
			continue
		}
		pat := strings.TrimPrefix(line, expectLogPrefix)
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatalf("case emitted a bad %spattern %q: %v", expectLogPrefix, pat, err)
		}
		// The refusal may be logged a moment after the case finished
		// waiting, e.g. a path response handled just before exit.
		deadline := time.Now().Add(5 * time.Second)
		for !re.MatchString(fwdsvcLog()) {
			if time.Now().After(deadline) {
				t.Fatalf("fwdsvc never logged a line matching %q", pat)
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Logf("fwdsvc log matched %q", pat)
	}
}

// maybePreloadState copies cases/<name>.preload.state.json into the
// fwdsvc state dir before fwdsvc boots, when such a file exists. Lets a
// case start with a populated roster / banlist instead of empty state —
// useful for tests that need 50+ users without the case itself having
// to /join 50 ephemeral identities.
func maybePreloadState(t *testing.T, casePath, fwdsvcDir string) {
	t.Helper()
	base := strings.TrimSuffix(casePath, ".py")
	preload := base + ".preload.state.json"
	src, err := os.ReadFile(preload)
	if err != nil {
		if !os.IsNotExist(err) {
			t.Fatalf("read preload %s: %v", preload, err)
		}
		return
	}
	dst := filepath.Join(fwdsvcDir, "state.json")
	if err := os.WriteFile(dst, src, 0644); err != nil {
		t.Fatalf("write preload to %s: %v", dst, err)
	}
	t.Logf("preloaded %d bytes from %s into fwdsvc state.json",
		len(src), filepath.Base(preload))
}

// requireExe fails the test if exe isn't on PATH. Returns the resolved
// absolute path on success.
func requireExe(t *testing.T, exe string) string {
	t.Helper()
	p, err := exec.LookPath(exe)
	if err != nil {
		t.Skipf("%s not on PATH (install instructions: tests/interop/README.md): %v", exe, err)
	}
	return p
}

// requirePyImport skips the test when one of the listed Python modules
// isn't importable. Catches the common case of `pip install rns lxmf`
// not having been run.
func requirePyImport(t *testing.T, py string, mods ...string) {
	t.Helper()
	stmt := ""
	for _, m := range mods {
		stmt += "import " + m + ";"
	}
	cmd := exec.Command(py, "-c", stmt)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("python module(s) not importable (need: pip install rns lxmf):\n%s%v", out, err)
	}
}

// requireFwdsvc returns a path to a freshly built fwdsvc binary in a
// tempdir. Building from source rather than reusing whatever is in the
// repo root makes the harness deterministic across local + CI.
func requireFwdsvc(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "fwdsvc")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/fwdsvc")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build fwdsvc:\n%s%v", out, err)
	}
	return bin
}

// repoRoot walks up from this test file's location until it finds go.mod.
// Lets the harness find ./cmd/fwdsvc and ./tests/interop/cases regardless
// of where `go test` was invoked from.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	dir := filepath.Dir(thisFile)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod walking up from test file")
		}
		dir = parent
	}
}

// pickFreePort asks the OS for a free TCP port and returns it. The port
// briefly held by the listener is released before the function returns;
// there's a tiny TOCTOU window before the harness reuses it but in
// practice on a quiet host it's fine.
func pickFreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// waitForListen polls until something accepts connections on host:port,
// or the deadline expires.
func waitForListen(host string, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("nothing listening on %s after %s", addr, timeout)
}

// writeRnsdConfig drops a Reticulum config into dir/config that brings
// up a single TCPServerInterface on localhost:port. Transport mode is
// enabled so the rnsd will route between connected clients (fwdsvc and
// the Python case scripts).
func writeRnsdConfig(t *testing.T, dir string, port int) {
	t.Helper()
	cfg := fmt.Sprintf(`[reticulum]
enable_transport = yes
share_instance = no
panic_on_interface_error = no

[logging]
loglevel = 7

[interfaces]

  [[Default Interface]]
    type = AutoInterface
    enabled = no

  [[harness]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = %d
`, port)
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0644); err != nil {
		t.Fatalf("write rnsd config: %v", err)
	}
}

// spawnRnsd starts the rnsd subprocess against the config dir we wrote.
// Returns a cancel function that stops the daemon and dumps captured
// output if the test failed.
func spawnRnsd(t *testing.T, configDir string) func() {
	t.Helper()
	return spawnRnsdCmd(t, configDir, "rnsd")
}

// spawnRnsdCmd runs argv (rnsd, or the interpreter plus rnsd_lax.py)
// with the harness's rnsd flags appended.
func spawnRnsdCmd(t *testing.T, configDir string, argv ...string) func() {
	t.Helper()
	// -v repeated 7× pushes RNS to LOG_EXTREME — without that, link_table
	// forwarding decisions and packet drops happen silently and we can't
	// pin down where in the relay path a packet went missing.
	// PYTHONUNBUFFERED=1 is critical: when stdout is piped to our captures,
	// Python switches to block buffering by default and we see nothing
	// until rnsd exits.
	args := append(argv[1:], "--config", configDir,
		"-v", "-v", "-v", "-v", "-v", "-v", "-v")
	cmd := exec.Command(argv[0], args...)
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1", "PYTHONIOENCODING=utf-8")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rnsd: %v", err)
	}

	var out strings.Builder
	var mu sync.Mutex
	tee := func(r io.Reader, label string) {
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 64*1024), 1024*1024)
		for s.Scan() {
			mu.Lock()
			fmt.Fprintf(&out, "[%s] %s\n", label, s.Text())
			mu.Unlock()
		}
	}
	go tee(stdout, "rnsd")
	go tee(stderr, "rnsd!")

	return func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() || os.Getenv("INTEROP_DUMP_LOGS") == "1" {
			mu.Lock()
			t.Logf("rnsd output:\n%s", out.String())
			mu.Unlock()
		}
	}
}

// writeFwdsvcConfig builds a minimal fwdsvc config that points at our
// localhost rnsd and stores all state inside dir. Identity is left
// auto-generated on first start so each harness run gets a fresh
// service identity (no contamination from a prior run).
func writeFwdsvcConfig(t *testing.T, dir string, port int, extraService string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.toml")
	cfg := fmt.Sprintf(`[service]
display_name      = "Interop Test Forwarder"
identity_path     = %q
state_path        = %q
history_path      = %q
log_path          = %q
prune_after       = "4w"
prune_interval    = "1h"
announce_interval = "10m"
max_inbound_chars = 500
max_members       = 0
log_level         = "debug"
%s
[[interfaces]]
type    = "tcp_client"
addr    = "127.0.0.1:%d"
timeout = "10s"

[replay]
count   = 100
max_age = "7d"

admins = []
mods   = []
`,
		filepath.Join(dir, "identity"),
		filepath.Join(dir, "state.json"),
		filepath.Join(dir, "history.json"),
		filepath.Join(dir, "fwdsvc.log"),
		extraService,
		port,
	)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0644); err != nil {
		t.Fatalf("write fwdsvc config: %v", err)
	}
	return cfgPath
}

// spawnFwdsvc starts fwdsvc with the harness config and parses its
// startup output for the delivery destination hash. Returns a cancel
// closure and the hash. Times out after 30s if the daemon never logs
// the expected line.
func spawnFwdsvc(t *testing.T, bin, configPath, dir string) (func(), string, func() string) {
	t.Helper()
	cmd := exec.Command(bin, "--config", configPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fwdsvc: %v", err)
	}

	var out strings.Builder
	var mu sync.Mutex
	hashCh := make(chan string, 1)
	scan := func(r io.Reader, label string) {
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 64*1024), 1024*1024)
		for s.Scan() {
			line := s.Text()
			mu.Lock()
			fmt.Fprintf(&out, "[%s] %s\n", label, line)
			mu.Unlock()
			if m := fwdsvcDeliveryRe.FindStringSubmatch(line); m != nil {
				select {
				case hashCh <- m[1]:
				default:
				}
			}
		}
	}
	go scan(stdout, "fwdsvc")
	go scan(stderr, "fwdsvc!")

	cleanup := func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() || os.Getenv("INTEROP_DUMP_LOGS") == "1" {
			mu.Lock()
			t.Logf("fwdsvc output:\n%s", out.String())
			mu.Unlock()
		}
	}

	snapshot := func() string {
		mu.Lock()
		defer mu.Unlock()
		return out.String()
	}

	select {
	case hash := <-hashCh:
		return cleanup, hash, snapshot
	case <-time.After(30 * time.Second):
		cleanup()
		t.Fatalf("fwdsvc never logged delivery destination within 30s; output:\n%s", snapshot())
	}
	return cleanup, "", snapshot // unreachable
}

// discoverCases finds every *.py file in tests/interop/cases/ excluding
// any leading underscore (reserved for shared-module helpers).
func discoverCases(t *testing.T) []string {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "tests", "interop", "cases")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read cases dir: %v", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".py") || strings.HasPrefix(name, "_") {
			continue
		}
		out = append(out, filepath.Join(dir, name))
	}
	return out
}

// runCase invokes a single Python case with --rnsd and --fwdsvc args
// and asserts exit code 0 within caseTimeout. If the case name contains
// "_xfail", a non-zero exit is reported as a known failure (expected
// to fail today, will be flipped to a real assertion when fixed).
func runCase(t *testing.T, py, script string, port int, fwdsvcHash, fwdsvcDir string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), caseTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, py,
		script,
		"--rnsd", fmt.Sprintf("127.0.0.1:%d", port),
		"--fwdsvc", fwdsvcHash,
	)
	// INTEROP_LOGLEVEL=7 = RNS LOG_EXTREME — flips on every link / resource
	// / decrypt diagnostic so a failed case dumps why the receiver dropped
	// our packet. Off by default (4 = INFO) to keep passing-case logs sane.
	logLevel := os.Getenv("INTEROP_LOGLEVEL")
	if logLevel == "" {
		logLevel = "4"
	}
	cmd.Env = append(os.Environ(),
		"PYTHONUNBUFFERED=1",
		"PYTHONIOENCODING=utf-8",
		"INTEROP_LOGLEVEL="+logLevel,
	)

	out, err := cmd.CombinedOutput()
	xfail := strings.Contains(filepath.Base(script), "_xfail")

	if ctx.Err() == context.DeadlineExceeded {
		if xfail {
			t.Logf("case timed out (xfail; %s):\n%s", caseTimeout, out)
			t.Skipf("xfail timeout — case will be enabled once the underlying bug is fixed")
		}
		t.Fatalf("case timed out after %s; output:\n%s", caseTimeout, out)
	}

	if err != nil {
		if xfail {
			t.Logf("case failed (xfail):\n%s%v", out, err)
			t.Skipf("xfail — case will be enabled once the underlying bug is fixed")
		}
		t.Fatalf("case failed: %v\noutput:\n%s", err, out)
	}
	t.Logf("case output:\n%s", out)
	return string(out)
}
