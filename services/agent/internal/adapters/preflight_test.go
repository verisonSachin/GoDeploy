package adapters

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestServerInspectCollectsReadOnlyInventory(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Handlers["uname"] = func(_ context.Context, args []string) CommandResult {
		return CommandResult{Stdout: "x86_64\n"}
	}
	runner.Handlers["df"] = func(_ context.Context, args []string) CommandResult {
		return CommandResult{Stdout: "Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/sda 1000 250 750 25% /\n"}
	}
	runner.Handlers["free"] = func(_ context.Context, args []string) CommandResult {
		return CommandResult{Stdout: "              total        used\nMem:          1024         256\n"}
	}
	runner.Handlers["docker"] = func(_ context.Context, args []string) CommandResult {
		return CommandResult{Stdout: "27.0.0\n"}
	}
	runner.Handlers["ufw"] = func(_ context.Context, args []string) CommandResult {
		return CommandResult{Stdout: "Status: active\n"}
	}

	fs := NewMemFileSystem()
	fs.Files["/etc/os-release"] = []byte("NAME=\"Ubuntu\"\nVERSION=\"24.04 LTS (Noble Numbat)\"\n")
	provisioner := NewProvisioner(runner, fs)
	payload, _ := json.Marshal(contracts.ServerInspectPayload{
		Checks: []string{"os", "architecture", "disk", "memory", "docker", "ufw"},
	})

	result, err := provisioner.ServerInspect(context.Background(), contracts.OperationEnvelope{
		OperationID:    "op-inspect",
		IdempotencyKey: "idem-inspect",
		Payload:        payload,
	}, Hooks{})
	if err != nil {
		t.Fatalf("ServerInspect returned error: %v", err)
	}
	if result.State != contracts.JobStateSucceeded {
		t.Fatalf("expected succeeded, got %q", result.State)
	}

	var inventory map[string]any
	if err := json.Unmarshal([]byte(result.Summary), &inventory); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if _, ok := inventory["os"]; !ok {
		t.Fatal("missing os inventory")
	}
	if _, ok := inventory["architecture"]; !ok {
		t.Fatal("missing architecture inventory")
	}
	if len(runner.Calls) != 5 {
		t.Fatalf("expected 5 direct command calls, got %d", len(runner.Calls))
	}
	for _, call := range runner.Calls {
		if call.Name == "sh" || call.Name == "bash" {
			t.Fatalf("inspection attempted shell execution: %v", call)
		}
	}
}
