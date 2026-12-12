package backups

import (
	"context"
	"errors"
	"testing"
	"time"
)

func validSchedule() Schedule {
	return Schedule{
		OrganizationID: "org-1", ApplicationID: "app-1",
		CronExpression: "0 2 * * *", SQLitePath: "/var/lib/godeploy/app.db",
		DestinationPrefix: "/var/lib/godeploy/backups/app-1",
		RetentionCount:    14, EncryptionRequired: true, Enabled: true,
	}
}

func TestScheduleValidationAndPersistence(t *testing.T) {
	store := NewMemoryStore()
	s := validSchedule()
	created, err := store.UpsertSchedule(context.Background(), s)
	if err != nil {
		t.Fatalf("upsert schedule failed: %v", err)
	}
	if created.ID == "" || !created.Enabled {
		t.Fatalf("unexpected schedule: %+v", created)
	}

	got, err := store.GetSchedule(context.Background(), s.OrganizationID, s.ApplicationID)
	if err != nil || got.ID != created.ID {
		t.Fatalf("get schedule failed: got=%+v err=%v", got, err)
	}

	record, err := store.CreateRecord(context.Background(), Record{
		OrganizationID: s.OrganizationID, ApplicationID: s.ApplicationID,
		ServerID: "srv-1", ScheduleID: created.ID, State: "Succeeded",
		SQLitePath: s.SQLitePath, ArtifactPath: s.DestinationPrefix + "/backup.db", Verified: true,
	})
	if err != nil {
		t.Fatalf("create record failed: %v", err)
	}
	records, err := store.ListRecords(context.Background(), s.OrganizationID, s.ApplicationID)
	if err != nil || len(records) != 1 || records[0].ID != record.ID {
		t.Fatalf("unexpected records: %+v err=%v", records, err)
	}
}

func TestExternalDestinationAndRetention(t *testing.T) {
	for _, raw := range []string{"", "s3://backups.example/acme/app-1"} {
		if err := ValidateExternalDestination(raw); err != nil {
			t.Fatalf("expected destination %q to be valid, got %v", raw, err)
		}
	}
	for _, raw := range []string{"https://backups.example/app", "s3://user:secret@bucket/path", "not-a-url"} {
		if err := ValidateExternalDestination(raw); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected destination %q to be rejected, got %v", raw, err)
		}
	}

	records := []Record{
		{ID: "oldest", CreatedAt: time.Unix(1, 0)},
		{ID: "middle", CreatedAt: time.Unix(2, 0)},
		{ID: "newest", CreatedAt: time.Unix(3, 0)},
	}
	pruned := RecordsToPrune(records, 2)
	if len(pruned) != 1 || pruned[0].ID != "oldest" {
		t.Fatalf("unexpected retention pruning: %+v", pruned)
	}
}

func TestScheduleRejectsInvalidPathsAndRetention(t *testing.T) {
	s := validSchedule()
	s.SQLitePath = "relative/app.db"
	if err := ValidateSchedule(s); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected invalid relative SQLite path, got %v", err)
	}

	s = validSchedule()
	s.RetentionCount = 366
	if err := ValidateSchedule(s); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected invalid retention count, got %v", err)
	}
}
