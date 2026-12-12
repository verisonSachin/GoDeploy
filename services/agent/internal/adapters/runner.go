package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// Hooks provides optional log and progress callbacks from an adapter execution to the Executor.
type Hooks struct {
	OnLog      func(stream, line string)
	OnProgress func(step, message string, percent int)
}

func (h Hooks) log(stream, line string) {
	if h.OnLog != nil && line != "" {
		h.OnLog(stream, line)
	}
}

func (h Hooks) progress(step, message string, percent int) {
	if h.OnProgress != nil {
		h.OnProgress(step, message, percent)
	}
}

// CommandRunner executes allowlisted system binaries with explicit argument slices (never a shell).
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, stderr string, exitCode int, err error)
}

// FileSystem abstracts atomic configuration file writes and reads for production and tests.
type FileSystem interface {
	WriteFileAtomic(path string, data []byte, perm os.FileMode) error
	ReadFile(path string) ([]byte, error)
	MkdirAll(path string, perm os.FileMode) error
	Remove(path string) error
	Stat(path string) (os.FileInfo, error)
}

// OSCommandRunner executes real host commands via exec.CommandContext without shell invocation.
type OSCommandRunner struct{}

// Run executes name with explicit args. Shell binaries are strictly prohibited.
func (OSCommandRunner) Run(ctx context.Context, name string, args ...string) (string, string, int, error) {
	base := filepath.Base(strings.TrimSpace(name))
	switch base {
	case "", "sh", "bash", "dash", "zsh", "ash", "ksh":
		return "", "", -1, fmt.Errorf("shell execution (%q) is prohibited", name)
	}

	cmd := exec.CommandContext(ctx, name, args...)
	if base == "apt-get" {
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

// OSFileSystem performs real OS filesystem operations with atomic temp-file writes.
type OSFileSystem struct{}

// WriteFileAtomic writes data to a temporary file in the target directory, applies perm, syncs, and renames.
func (OSFileSystem) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".godeploy-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false
	return nil
}

// ReadFile reads the contents of path.
func (OSFileSystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// MkdirAll creates a directory path with perm.
func (OSFileSystem) MkdirAll(path string, perm os.FileMode) error {
	return os.MkdirAll(path, perm)
}

// Remove deletes path.
func (OSFileSystem) Remove(path string) error {
	return os.Remove(path)
}

// Stat returns os.FileInfo for path.
func (OSFileSystem) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// Provisioner implements typed Phase 5 host provisioning adapters backed by CommandRunner and FileSystem.
type Provisioner struct {
	runner          CommandRunner
	fs              FileSystem
	healthCheck     func(context.Context, int, string) error
	agentPrivKeyPEM string
}

// SetAgentPrivateKeyPEM configures the agent's private key used to unseal encrypted deployment secrets.
func (p *Provisioner) SetAgentPrivateKeyPEM(keyPEM string) {
	p.agentPrivKeyPEM = strings.TrimSpace(keyPEM)
}

// NewProvisioner creates a Provisioner using the provided runner and fs (defaulting to OS implementations).
func NewProvisioner(runner CommandRunner, fs FileSystem) *Provisioner {
	if runner == nil {
		runner = OSCommandRunner{}
	}
	if fs == nil {
		fs = OSFileSystem{}
	}
	return &Provisioner{
		runner:      runner,
		fs:          fs,
		healthCheck: checkApplicationHealth,
	}
}

func decodePayload[T any](opType contracts.OperationType, raw json.RawMessage) (T, error) {
	var zero T
	if err := contracts.ValidatePayload(opType, raw); err != nil {
		return zero, err
	}
	if err := json.Unmarshal(raw, &zero); err != nil {
		return zero, fmt.Errorf("decode %s payload: %w", opType, err)
	}
	return zero, nil
}

func failedResult(env contracts.OperationEnvelope, code, summary string, exitCode int, err error) (contracts.OperationResult, error) {
	if exitCode == 0 {
		exitCode = 1
	}
	return contracts.OperationResult{
		OperationID:    env.OperationID,
		IdempotencyKey: env.IdempotencyKey,
		State:          contracts.JobStateFailed,
		ExitCode:       exitCode,
		Summary:        summary,
		ErrorCode:      code,
		ErrorMessage:   err.Error(),
	}, err
}

func succeededResult(env contracts.OperationEnvelope, summary string) contracts.OperationResult {
	return contracts.OperationResult{
		OperationID:    env.OperationID,
		IdempotencyKey: env.IdempotencyKey,
		State:          contracts.JobStateSucceeded,
		ExitCode:       0,
		Summary:        summary,
	}
}

func (p *Provisioner) runChecked(ctx context.Context, hooks Hooks, name string, args ...string) (string, string, int, error) {
	hooks.log("system", fmt.Sprintf("exec: %s %s", name, strings.Join(args, " ")))
	stdout, stderr, code, err := p.runner.Run(ctx, name, args...)
	if strings.TrimSpace(stdout) != "" {
		hooks.log("stdout", strings.TrimSpace(stdout))
	}
	if strings.TrimSpace(stderr) != "" {
		hooks.log("stderr", strings.TrimSpace(stderr))
	}
	return stdout, stderr, code, err
}

// RecordedCommand captures a single command invocation in FakeCommandRunner.
type RecordedCommand struct {
	Name string
	Args []string
}

// CommandResult configures a mocked response for FakeCommandRunner.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

// FakeCommandRunner is an in-memory deterministic CommandRunner for unit tests.
type FakeCommandRunner struct {
	mu       sync.Mutex
	Calls    []RecordedCommand
	Handlers map[string]func(ctx context.Context, args []string) CommandResult
	Default  func(ctx context.Context, name string, args []string) CommandResult
}

// NewFakeCommandRunner initializes a FakeCommandRunner.
func NewFakeCommandRunner() *FakeCommandRunner {
	return &FakeCommandRunner{
		Handlers: make(map[string]func(ctx context.Context, args []string) CommandResult),
	}
}

// Run records the command invocation and returns the configured mock response.
func (f *FakeCommandRunner) Run(ctx context.Context, name string, args ...string) (string, string, int, error) {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "sh" || base == "bash" {
		return "", "", -1, fmt.Errorf("shell execution (%q) is prohibited", name)
	}

	argsCopy := append([]string(nil), args...)
	f.mu.Lock()
	f.Calls = append(f.Calls, RecordedCommand{Name: name, Args: argsCopy})
	key := name
	if len(args) > 0 {
		key = name + " " + strings.Join(args, " ")
	}
	exactFn := f.Handlers[key]
	binFn := f.Handlers[name]
	defFn := f.Default
	f.mu.Unlock()

	var res CommandResult
	switch {
	case exactFn != nil:
		res = exactFn(ctx, argsCopy)
	case binFn != nil:
		res = binFn(ctx, argsCopy)
	case defFn != nil:
		res = defFn(ctx, name, argsCopy)
	}
	return res.Stdout, res.Stderr, res.ExitCode, res.Err
}

// MemFileSystem is an in-memory FileSystem implementation for unit tests.
type MemFileSystem struct {
	mu    sync.RWMutex
	Files map[string][]byte
	Perms map[string]os.FileMode
	Dirs  map[string]os.FileMode
}

// NewMemFileSystem initializes an empty in-memory FileSystem.
func NewMemFileSystem() *MemFileSystem {
	return &MemFileSystem{
		Files: make(map[string][]byte),
		Perms: make(map[string]os.FileMode),
		Dirs:  make(map[string]os.FileMode),
	}
}

// WriteFileAtomic stores a copy of data at path with perm.
func (m *MemFileSystem) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := filepath.Dir(path)
	if _, ok := m.Dirs[dir]; !ok {
		m.Dirs[dir] = 0o755
	}
	m.Files[path] = append([]byte(nil), data...)
	m.Perms[path] = perm
	return nil
}

// ReadFile returns the file bytes at path or os.ErrNotExist.
func (m *MemFileSystem) ReadFile(path string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, ok := m.Files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

// MkdirAll records the directory creation with perm.
func (m *MemFileSystem) MkdirAll(path string, perm os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Dirs[path] = perm
	return nil
}

// Remove deletes a file from MemFileSystem.
func (m *MemFileSystem) Remove(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Files[path]; !ok {
		return os.ErrNotExist
	}
	delete(m.Files, path)
	delete(m.Perms, path)
	return nil
}

// Stat returns minimal os.FileInfo or os.ErrNotExist.
func (m *MemFileSystem) Stat(path string) (os.FileInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if data, ok := m.Files[path]; ok {
		return memFileInfo{name: filepath.Base(path), size: int64(len(data)), mode: m.Perms[path]}, nil
	}
	if mode, ok := m.Dirs[path]; ok {
		return memFileInfo{name: filepath.Base(path), mode: mode | os.ModeDir | 0o111}, nil
	}
	return nil, os.ErrNotExist
}

type memFileInfo struct {
	name string
	size int64
	mode os.FileMode
}

func (i memFileInfo) Name() string       { return i.name }
func (i memFileInfo) Size() int64        { return i.size }
func (i memFileInfo) Mode() os.FileMode  { return i.mode }
func (i memFileInfo) ModTime() time.Time { return time.Time{} }
func (i memFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i memFileInfo) Sys() any           { return nil }
