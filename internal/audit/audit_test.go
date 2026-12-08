package audit

import (
	"context"
	"testing"

	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestRecorderRedactsParamsAndIsolatesOrganizations(t *testing.T) {
	store := NewMemoryStore()
	rec := NewRecorder(store)

	_, err := rec.Record(context.Background(), Event{
		OrganizationID: "org-1",
		ActorUserID:    "usr-1",
		ActorRole:      contracts.RoleOwner,
		Action:         "server.bootstrap",
		ResourceType:   "server",
		ResourceID:     "srv-1",
		RedactedParams: map[string]any{
			"host":        "192.0.2.10",
			"ssh_private": "BEGIN PRIVATE KEY",
			"api_token":   "secret-tok",
		},
		Outcome: OutcomeSucceeded,
	})
	if err != nil {
		t.Fatalf("record failed: %v", err)
	}

	_, err = rec.Record(context.Background(), Event{
		OrganizationID: "org-2",
		ActorUserID:    "usr-2",
		ActorRole:      contracts.RoleAdmin,
		Action:         "project.create",
		ResourceType:   "project",
		ResourceID:     "prj-2",
		Outcome:        OutcomeSucceeded,
	})
	if err != nil {
		t.Fatalf("record org-2 failed: %v", err)
	}

	org1Events, err := store.ListByOrganization(context.Background(), "org-1", 10)
	if err != nil {
		t.Fatalf("list org-1 failed: %v", err)
	}
	if len(org1Events) != 1 {
		t.Fatalf("expected 1 event for org-1, got %d", len(org1Events))
	}
	if org1Events[0].RedactedParams["ssh_private"] != logging.RedactedPlaceholder ||
		org1Events[0].RedactedParams["api_token"] != logging.RedactedPlaceholder {
		t.Fatalf("expected sensitive fields redacted, got %+v", org1Events[0].RedactedParams)
	}
}
