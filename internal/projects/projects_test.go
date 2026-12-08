package projects

import (
	"context"
	"errors"
	"testing"
)

func TestProjectsAndAssignments(t *testing.T) {
	svc := NewService(NewMemoryStore())
	p1, err := svc.Create(context.Background(), "org-1", "billing-api", "Billing API", "Go billing service")
	if err != nil {
		t.Fatalf("create project failed: %v", err)
	}
	if _, err := svc.Create(context.Background(), "org-1", "billing-api", "Dup", ""); !errors.Is(err, ErrSlugTaken) {
		t.Fatalf("expected ErrSlugTaken, got %v", err)
	}

	if _, err := svc.Get(context.Background(), "org-2", p1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-org project get to fail with ErrNotFound, got %v", err)
	}

	if err := svc.AssignUser(context.Background(), "org-1", p1.ID, "usr-dev"); err != nil {
		t.Fatalf("assign user failed: %v", err)
	}
	assigned, err := svc.ListAssignedProjectIDs(context.Background(), "org-1", "usr-dev")
	if err != nil || !assigned[p1.ID] {
		t.Fatalf("expected project %s to be assigned, got %+v err=%v", p1.ID, assigned, err)
	}
}
