package pluginservice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func ipcTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cliamp-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	t.Setenv("TMPDIR", dir)
	return dir
}

func ipcService(t *testing.T, id string, permissions ...string) *Service {
	t.Helper()
	var cfg map[string]map[string]string
	if len(permissions) > 0 {
		cfg = map[string]map[string]string{"": {"allowed_ipc": strings.Join(permissions, ",")}}
	}
	s := New(id, cfg, nil, permissions)
	t.Cleanup(s.Close)
	return s
}

func TestIPCCallsReadWriteClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord-ipc-0")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	release := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil {
			serverDone <- err
			return
		}
		if string(buf) != "hello" {
			serverDone <- errors.New("unexpected request: " + string(buf))
			return
		}
		if _, err := conn.Write([]byte("world")); err != nil {
			serverDone <- err
			return
		}
		<-release
		serverDone <- nil
	}()

	s := ipcService(t, "test", "ipc:$TMPDIR/discord-ipc-*")

	h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord-ipc-0"}).(args)
	if h["pid"] != os.Getpid() {
		t.Fatalf("connect pid = %v, want %d", h["pid"], os.Getpid())
	}
	if h["id"] == nil {
		t.Fatal("connect returned no id")
	}
	id := h["id"]
	if got := call(t, s, "ipc.write", args{"id": id, "data": "aGVsbG8="}); got != true {
		t.Fatalf("write = %v, want true", got)
	}
	read := call(t, s, "ipc.read", args{"id": id, "max_bytes": 16, "timeout_ms": 1000}).(args)
	if string(read["data"].([]byte)) != "world" || read["eof"] != false {
		t.Fatalf("read = %#v", read)
	}

	start := time.Now()
	empty := call(t, s, "ipc.read", args{"id": id, "max_bytes": 16, "timeout_ms": 50}).(args)
	if len(empty["data"].([]byte)) != 0 || empty["eof"] != false {
		t.Fatalf("timeout read = %#v", empty)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout read took %s", time.Since(start))
	}

	close(release)
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	eof := call(t, s, "ipc.read", args{"id": id, "max_bytes": 16, "timeout_ms": 1000}).(args)
	if len(eof["data"].([]byte)) != 0 || eof["eof"] != true {
		t.Fatalf("eof read = %#v", eof)
	}

	callError(t, s, "ipc.read", args{"id": id, "max_bytes": maxIPCBytes + 1})
	callError(t, s, "ipc.read", args{"id": id, "timeout_ms": 5001})
	callError(t, s, "ipc.write", args{"id": id, "data": make([]byte, maxIPCBytes+1)})
	if got := call(t, s, "ipc.close", args{"id": id}); got != true {
		t.Fatalf("close = %v, want true", got)
	}
	if err := callError(t, s, "ipc.read", args{"id": id}); !strings.Contains(err, "unknown") {
		t.Fatal(err)
	}
}

func TestIPCPermissionsAndForbiddenEndpoints(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLIAMP_CONFIG_DIR", cfgDir)
	sock := filepath.Join(cfgDir, "cliamp.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	scoped := ipcService(t, "scoped", "ipc:$TMPDIR/discord-ipc-*")
	if err := callError(t, scoped, "ipc.connect", args{"path": "$TMPDIR/other.sock"}); !strings.Contains(err, "does not allow") {
		t.Fatal(err)
	}

	reserved := ipcService(t, "reserved", "ipc:$TMPDIR/cfg/cliamp.sock", "ipc:$TMPDIR/cfg/cliamp.sock.pid")
	for _, path := range []string{"$TMPDIR/cfg/cliamp.sock", "$TMPDIR/cfg/cliamp.sock.pid"} {
		if err := callError(t, reserved, "ipc.connect", args{"path": path}); !strings.Contains(err, "reserved") {
			t.Fatalf("%s: %v", path, err)
		}
	}

	alias := filepath.Join(dir, "discord-ipc-0")
	if err := os.Link(sock, alias); err != nil {
		t.Fatalf("hard-link cliamp socket: %v", err)
	}
	aliased := ipcService(t, "aliased", "ipc:$TMPDIR/discord-ipc-*")
	if err := callError(t, aliased, "ipc.connect", args{"path": "$TMPDIR/discord-ipc-0"}); !strings.Contains(err, "reserved") {
		t.Fatalf("hard-link alias: %v", err)
	}

	none := ipcService(t, "none")
	if err := callError(t, none, "ipc.connect", args{"path": "$TMPDIR/x.sock"}); !strings.Contains(err, "permission") {
		t.Fatal(err)
	}
	invalid := ipcService(t, "invalid", "ipc:/etc/passwd")
	if err := callError(t, invalid, "ipc.connect", args{"path": "$TMPDIR/x.sock"}); !strings.Contains(err, "invalid ipc permission") {
		t.Fatal(err)
	}

	escape := filepath.Join(dir, "escape")
	if err := os.Symlink("/etc/passwd", escape); err != nil {
		t.Skipf("symlink: %v", err)
	}
	symlinked := ipcService(t, "symlink", "ipc:$TMPDIR/escape")
	if err := callError(t, symlinked, "ipc.connect", args{"path": "$TMPDIR/escape"}); !strings.Contains(err, "outside") {
		t.Fatal(err)
	}
}

func TestIPCConnectionLimitAndServiceClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, maxIPCConnections+1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	s := ipcService(t, "test", "ipc:$TMPDIR/discord.sock")
	ids := make([]any, 0, maxIPCConnections)
	for range maxIPCConnections {
		h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}).(args)
		ids = append(ids, h["id"])
	}
	if err := callError(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}); !strings.Contains(err, "limit") {
		t.Fatal(err)
	}
	if got := call(t, s, "ipc.close", args{"id": ids[0]}); got != true {
		t.Fatalf("close = %v", got)
	}
	call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"})

	var conns []net.Conn
	deadline := time.After(2 * time.Second)
	for len(conns) < maxIPCConnections+1 {
		select {
		case conn := <-accepted:
			conns = append(conns, conn)
		case <-deadline:
			t.Fatalf("accepted %d connections, want %d", len(conns), maxIPCConnections+1)
		}
	}
	s.Close()
	for _, conn := range conns {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, err := conn.Read(make([]byte, 1))
		if err == nil {
			t.Fatal("connection still open after service Close")
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("connection still open after service Close")
		}
		_ = conn.Close()
	}
	if err := callError(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}); !strings.Contains(err, "closed") {
		t.Fatal(err)
	}
}

func TestIPCReadHonorsCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peerDone := make(chan struct{})
	defer close(peerDone)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-peerDone
	}()

	s := ipcService(t, "test", "ipc:$TMPDIR/discord.sock")
	h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}).(args)
	id := h["id"]

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		params, _ := json.Marshal(args{"id": id, "max_bytes": 16, "timeout_ms": 5000})
		_, err := s.Call(ctx, "ipc.read", params)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ipc.read did not return after cancellation")
	}
}

func TestIPCTimeoutValidation(t *testing.T) {
	if got, err := ipcTimeout(0, defaultIPCReadWait); err != nil || got != defaultIPCReadWait {
		t.Fatalf("default timeout = %v, %v", got, err)
	}
	if got, err := ipcTimeout(50, requestTimeout); err != nil || got != 50*time.Millisecond {
		t.Fatalf("50 ms timeout = %v, %v", got, err)
	}
	for _, ms := range []int{-1, 5001, int(18446744073710)} {
		if _, err := ipcTimeout(ms, requestTimeout); err == nil {
			t.Errorf("ipcTimeout(%d) accepted an invalid timeout", ms)
		}
	}
}

func TestIPCDefaultDeadlinePreservesShortContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	deadline := ipcDeadline(ctx, 100*time.Millisecond)
	if !deadline.After(start.Add(20 * time.Millisecond)) {
		t.Fatalf("deadline %v leaves less than 20 ms from %v", deadline, start)
	}
	if end, ok := ctx.Deadline(); !ok || deadline.After(end) {
		t.Fatalf("deadline %v exceeds context deadline %v", deadline, end)
	}
}

func TestIPCReleaseClosesConnections(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for range 2 {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	s := ipcService(t, "test", "ipc:$TMPDIR/discord.sock")
	ids := make([]any, 0, 2)
	for range 2 {
		h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}).(args)
		ids = append(ids, h["id"])
	}
	conns := make([]net.Conn, 0, 2)
	for range 2 {
		select {
		case conn := <-accepted:
			conns = append(conns, conn)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for accepted connections")
		}
	}
	s.ReleaseIPC()
	for _, conn := range conns {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, err := conn.Read(make([]byte, 1))
		if err == nil {
			t.Fatal("connection still open after ReleaseIPC")
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("connection still open after ReleaseIPC")
		}
		_ = conn.Close()
	}
	for _, id := range ids {
		if err := callError(t, s, "ipc.close", args{"id": id}); !strings.Contains(err, "unknown") {
			t.Fatal(err)
		}
	}
	if h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord.sock"}).(args); h["id"] == nil {
		t.Fatal("connect after ReleaseIPC returned no id")
	}
}

type partialIPCConn struct {
	closed bool
}

func (c *partialIPCConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *partialIPCConn) Write(p []byte) (int, error) {
	if len(p) > 1 {
		return 1, errors.New("write failed after one byte")
	}
	return len(p), nil
}
func (c *partialIPCConn) SetDeadline(time.Time) error { return nil }
func (c *partialIPCConn) Close() error {
	c.closed = true
	return nil
}

func TestIPCWritePartialFailureDropsConnection(t *testing.T) {
	s := New("test", nil, nil, nil)
	t.Cleanup(s.Close)
	conn := &partialIPCConn{}
	s.mu.Lock()
	s.ipcs[1] = conn
	s.mu.Unlock()
	if err := callError(t, s, "ipc.write", args{"id": 1, "data": "aGVsbG8="}); !strings.Contains(err, "write failed") {
		t.Fatal(err)
	}
	if !conn.closed {
		t.Fatal("partial write left the connection open")
	}
	if err := callError(t, s, "ipc.read", args{"id": 1}); !strings.Contains(err, "unknown") {
		t.Fatal(err)
	}
}

func TestIPCRejectsWritableParentDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	unsafe := filepath.Join(dir, "writable")
	if err := os.Mkdir(unsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(unsafe, "discord.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := ipcService(t, "test", "ipc:$TMPDIR/writable/discord.sock")
	if err := callError(t, s, "ipc.connect", args{"path": "$TMPDIR/writable/discord.sock"}); !strings.Contains(err, "writable parent") {
		t.Fatal(err)
	}
}

func TestIPCMalformedParameters(t *testing.T) {
	s := testService(t, "test", nil, nil)
	if _, err := s.Call(t.Context(), "ipc.connect", json.RawMessage(`{`)); err == nil {
		t.Fatal("malformed ipc.connect accepted")
	}
	if _, err := s.Call(t.Context(), "ipc.read", json.RawMessage(`{"id":1,"data":"!!!invalid-base64"}`)); err == nil {
		t.Fatal("malformed base64 accepted")
	}
	if err := callError(t, s, "ipc.other", args{}); !strings.Contains(err, "unknown ipc method") {
		t.Fatal(err)
	}
}

func TestIPCBarePatternMatchesDirectChildrenOfAllowedRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord-ipc-3")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	s := ipcService(t, "bare", "ipc:discord-ipc-*")
	h := call(t, s, "ipc.connect", args{"path": "$TMPDIR/discord-ipc-3"}).(args)
	if h["id"] == nil {
		t.Fatal("connect returned no id")
	}
	if err := callError(t, s, "ipc.connect", args{"path": "$TMPDIR/nested/discord-ipc-3"}); !strings.Contains(err, "does not allow") {
		t.Fatal(err)
	}
}

func TestIPCRequiresManifestAndAllowlist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir := ipcTempDir(t)
	sock := filepath.Join(dir, "discord.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	const manifest = "ipc:$TMPDIR/discord.sock"
	connect := args{"path": "$TMPDIR/discord.sock"}

	noAllowlist := New("no-allowlist", nil, nil, []string{manifest})
	t.Cleanup(noAllowlist.Close)
	if err := callError(t, noAllowlist, "ipc.connect", connect); !strings.Contains(err, "allowlist") {
		t.Fatalf("missing allowlist: %v", err)
	}

	otherAllowed := New("other-allowed", map[string]map[string]string{"": {"allowed_ipc": "ipc:$TMPDIR/other.sock"}}, nil, []string{manifest})
	t.Cleanup(otherAllowed.Close)
	if err := callError(t, otherAllowed, "ipc.connect", connect); !strings.Contains(err, "allowlist") {
		t.Fatalf("mismatched allowlist: %v", err)
	}

	allowed := New("allowed", map[string]map[string]string{"": {"allowed_ipc": "ipc:$TMPDIR/discord.sock"}}, nil, []string{"ipc:$TMPDIR/other.sock"})
	t.Cleanup(allowed.Close)
	if err := callError(t, allowed, "ipc.connect", connect); !strings.Contains(err, "permission does not allow") {
		t.Fatalf("manifest mismatch: %v", err)
	}

	both := New("both", map[string]map[string]string{"": {"allowed_ipc": "$TMPDIR/discord.sock"}}, nil, []string{manifest})
	t.Cleanup(both.Close)
	if h := call(t, both, "ipc.connect", connect).(args); h["id"] == nil {
		t.Fatal("connect returned no id")
	}
}

func TestResolveAllowedIPC(t *testing.T) {
	allowedIPC := `ipc:$TMPDIR/discord-ipc-*, $XDG_RUNTIME_DIR/discord-ipc-*, \\.\pipe\discord-ipc-*, ,bad/path, ipc:`
	cfg := map[string]map[string]string{"": {"allowed_ipc": allowedIPC}}
	allowed, invalid := resolveAllowedIPC(cfg)
	if len(allowed) != 3 {
		t.Fatalf("allowed = %v, want 3 patterns", allowed)
	}
	wantInvalid := []string{"bad/path", "ipc:"}
	if strings.Join(invalid, ",") != strings.Join(wantInvalid, ",") {
		t.Fatalf("invalid = %v, want %v", invalid, wantInvalid)
	}
	if allowed, invalid := resolveAllowedIPC(nil); len(allowed) != 0 || len(invalid) != 0 {
		t.Fatalf("nil config: allowed = %v, invalid = %v", allowed, invalid)
	}
}
