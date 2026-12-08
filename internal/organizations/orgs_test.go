package organizations

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestOrganizationInvitationsAndLastOwnerProtection(t *testing.T) {
	svc := NewService(NewMemoryStore())
	org, ownerMem, err := svc.Create(context.Background(), "usr-owner", "acme-go", "Acme Go")
	if err != nil {
		t.Fatalf("create org failed: %v", err)
	}
	if ownerMem.Role != contracts.RoleOwner {
		t.Fatalf("expected Owner role, got %s", ownerMem.Role)
	}

	if _, _, err := svc.Create(context.Background(), "usr-other", "acme-go", "Dup"); !errors.Is(err, ErrSlugTaken) {
		t.Fatalf("expected ErrSlugTaken, got %v", err)
	}

	if err := svc.UpdateRole(context.Background(), org.ID, "usr-owner", contracts.RoleAdmin); !errors.Is(err, ErrLastOwnerProtected) {
		t.Fatalf("expected ErrLastOwnerProtected on demote, got %v", err)
	}
	if err := svc.RemoveMember(context.Background(), org.ID, "usr-owner"); !errors.Is(err, ErrLastOwnerProtected) {
		t.Fatalf("expected ErrLastOwnerProtected on remove, got %v", err)
	}

	_, rawToken, err := svc.Invite(context.Background(), org.ID, "usr-owner", "dev@example.com", contracts.RoleDeveloper, time.Hour)
	if err != nil {
		t.Fatalf("invite failed: %v", err)
	}

	if _, err := svc.AcceptInvitation(context.Background(), rawToken, "usr-wrong", "wrong@example.com"); !errors.Is(err, ErrInvitationEmailDiff) {
		t.Fatalf("expected ErrInvitationEmailDiff, got %v", err)
	}

	mem, err := svc.AcceptInvitation(context.Background(), rawToken, "usr-dev", "dev@example.com")
	if err != nil {
		t.Fatalf("accept invitation failed: %v", err)
	}
	if mem.Role != contracts.RoleDeveloper {
		t.Fatalf("expected Developer membership, got %s", mem.Role)
	}

	if _, err := svc.AcceptInvitation(context.Background(), rawToken, "usr-dev", "dev@example.com"); !errors.Is(err, ErrInvitationInvalid) {
		t.Fatalf("expected reused invite to fail, got %v", err)
	}
}
