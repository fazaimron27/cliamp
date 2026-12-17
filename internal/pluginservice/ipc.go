package pluginservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bjarneo/cliamp/internal/appdir"
	"github.com/bjarneo/cliamp/internal/pluginipc"
	"github.com/bjarneo/cliamp/ipc"
)

const (
	maxIPCConnections   = 8
	ipcDeadlineMargin   = 75 * time.Millisecond
	ipcDeniedSocketBase = "cliamp.sock"
	ipcDeniedPIDBase    = "cliamp.sock.pid"
	ipcDeniedLockBase   = "cliamp.sock.lock"
)

// ipcConn is satisfied by net.Conn and *os.File (Windows named pipes).
type ipcConn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

func cliampReservedIPCPaths() []string {
	var paths []string
	if dir, err := appdir.Dir(); err == nil {
		paths = append(paths, filepath.Join(dir, ipcDeniedSocketBase), filepath.Join(dir, ipcDeniedPIDBase), filepath.Join(dir, ipcDeniedLockBase))
	}
	sock := ipc.DefaultSocketPath()
	return append(paths, sock, sock+".pid", sock+".lock")
}

func newIPCPolicy() *pluginipc.Policy {
	return pluginipc.NewPolicy(cliampReservedIPCPaths(), ipcDeniedSocketBase, ipcDeniedPIDBase, ipcDeniedLockBase)
}

// resolveAllowedIPC parses [plugins] allowed_ipc as a comma-separated list of
// ipc patterns. Entries may include the ipc: prefix used by manifest grants.
func resolveAllowedIPC(pluginCfg map[string]map[string]string) (allowed []pluginipc.Pattern, invalid []string) {
	for entry := range strings.SplitSeq(pluginCfg[""]["allowed_ipc"], ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		var (
			pattern pluginipc.Pattern
			err     error
		)
		if strings.HasPrefix(entry, pluginipc.Prefix) {
			pattern, err = pluginipc.ParsePermission(entry)
		} else {
			pattern, err = pluginipc.ParsePattern(entry)
		}
		if err != nil {
			invalid = append(invalid, entry)
			continue
		}
		allowed = append(allowed, pattern)
	}
	return allowed, invalid
}

func (s *Service) ipcCall(ctx context.Context, op string, params json.RawMessage) (any, error) {
	var p struct {
		Path      string
		ID        int64
		TimeoutMS int `json:"timeout_ms"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	switch op {
	case "connect":
		return s.ipcConnect(ctx, p.Path, p.TimeoutMS)
	case "close":
		return s.ipcClose(p.ID)
	}
	return nil, fmt.Errorf("unknown ipc method %q", op)
}

func ipcTimeout(timeoutMS int, fallback time.Duration) (time.Duration, error) {
	if timeoutMS < 0 {
		return 0, errors.New("timeout_ms cannot be negative")
	}
	if timeoutMS == 0 {
		return fallback, nil
	}
	maxMS := requestTimeout.Milliseconds()
	if int64(timeoutMS) > maxMS {
		return 0, fmt.Errorf("ipc timeout exceeds %d ms", maxMS)
	}
	return time.Duration(timeoutMS) * time.Millisecond, nil
}

func ipcDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	end, ok := ctx.Deadline()
	if !ok {
		return deadline
	}
	remaining := time.Until(end)
	if remaining <= 0 {
		return end
	}
	margin := ipcDeadlineMargin
	if quarter := remaining / 4; quarter < margin {
		margin = quarter
	}
	limit := end.Add(-margin)
	if limit.Before(deadline) {
		deadline = limit
	}
	return deadline
}

func (s *Service) ipcConnect(ctx context.Context, rawPath string, timeoutMS int) (any, error) {
	if s.ipcErr != nil {
		return nil, s.ipcErr
	}
	endpoint, err := s.ipcPolicy.Authorize(s.ipcPatterns, s.ipcAllowed, rawPath)
	if err != nil {
		return nil, err
	}
	timeout, err := ipcTimeout(timeoutMS, requestTimeout)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline := ipcDeadline(ctx, timeout)
	if !deadline.After(time.Now()) {
		return nil, context.DeadlineExceeded
	}

	// Reserve a slot before dialing so concurrent calls respect the cap.
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errors.New("plugin service closed")
	}
	if len(s.ipcs) >= maxIPCConnections {
		s.mu.Unlock()
		return nil, errors.New("ipc connection limit reached")
	}
	s.nextID++
	id := s.nextID
	epoch := s.ipcEpoch
	s.ipcs[id] = nil
	s.mu.Unlock()

	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	conn, err := dialIPC(dialCtx, endpoint)
	cancel()

	s.mu.Lock()
	if err != nil {
		delete(s.ipcs, id)
		s.mu.Unlock()
		return nil, err
	}
	if s.ctx.Err() != nil || s.ipcEpoch != epoch {
		delete(s.ipcs, id)
		s.mu.Unlock()
		_ = conn.Close()
		if s.ctx.Err() != nil {
			return nil, errors.New("plugin service closed")
		}
		return nil, errors.New("ipc connections released")
	}
	s.ipcs[id] = conn
	s.mu.Unlock()
	return map[string]any{"id": id, "pid": os.Getpid()}, nil
}

// ReleaseIPC closes the IPC connections owned by the current guest instance.
// The replacement guest starts with no connection IDs.
func (s *Service) ReleaseIPC() {
	s.mu.Lock()
	s.ipcEpoch++
	conns := s.ipcs
	s.ipcs = make(map[int64]ipcConn)
	s.mu.Unlock()
	for _, conn := range conns {
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (s *Service) ipcClose(id int64) (any, error) {
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errors.New("plugin service closed")
	}
	conn, ok := s.ipcs[id]
	if !ok {
		s.mu.Unlock()
		return nil, errors.New("unknown ipc connection id")
	}
	delete(s.ipcs, id)
	s.mu.Unlock()
	if conn == nil {
		return true, nil
	}
	return success(conn.Close())
}
