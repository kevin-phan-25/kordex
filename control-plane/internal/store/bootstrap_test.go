package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestBootstrapValidationFailsBeforeDatabaseAccess(t *testing.T) {
	for _, tc := range []struct{ name, subject string }{
		{"", "oidc-subject"}, {"bad\nname", "oidc-subject"}, {"valid name", ""}, {"valid name", "bad\nsubject"},
	} {
		if _, err := (&Store{}).BootstrapFirstOrganization(context.Background(), tc.name, tc.subject); err == nil {
			t.Fatalf("accepted invalid bootstrap input: name=%q subject=%q", tc.name, tc.subject)
		}
	}
}

func TestBootstrapFirstOrganizationIsAtomicAndOneShot(t *testing.T) {
	rawDSN := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if rawDSN == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("CI requires a disposable KORDEX_TEST_DATABASE_URL")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, rawDSN)
	if err != nil {
		t.Fatal("connect to disposable test database")
	}
	defer admin.Close(ctx)
	database := "bootstrap_test_" + NewID()[:8] + NewID()[9:13] + NewID()[14:18]
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()); err != nil {
		t.Fatal("create isolated test database:", err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{database}.Sanitize()); err != nil {
			t.Errorf("drop isolated test database: %v", err)
		}
	}()

	parsed, err := url.Parse(rawDSN)
	if err != nil {
		t.Fatal("parse test database URL:", err)
	}
	parsed.Path = "/" + database
	dsn := parsed.String()

	db, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal("open isolated database connection:", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal("migrate isolated database:", err)
	}

	type result struct {
		org Organization
		err error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, input := range []struct{ name, subject string }{
		{"Kordex Acceptance", "oidc-subject-a"}, {"Kordex Acceptance", "oidc-subject-b"},
	} {
		input := input
		wg.Add(1)
		go func() {
			defer wg.Done()
			org, err := db.BootstrapFirstOrganization(ctx, input.name, input.subject)
			results <- result{org: org, err: err}
		}()
	}
	wg.Wait()
	close(results)
	var org Organization
	succeeded, rejected := 0, 0
	for got := range results {
		switch {
		case got.err == nil:
			succeeded++
			org = got.org
		case errors.Is(got.err, ErrBootstrapAlreadyInitialized):
			rejected++
		default:
			t.Fatalf("bootstrap result: %v", got.err)
		}
	}
	if succeeded != 1 || rejected != 1 || org.ID == "" {
		t.Fatalf("one-shot bootstrap results: success=%d rejected=%d organization=%q", succeeded, rejected, org.ID)
	}
	var organizations, memberships, admins, auditEvents int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM organizations").Scan(&organizations); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM memberships").Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM memberships WHERE organization_id=$1 AND subject IN ('oidc-subject-a','oidc-subject-b') AND role='administrator'", org.ID).Scan(&admins); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE organization_id=$1 AND actor='installer-bootstrap'", org.ID).Scan(&auditEvents); err != nil {
		t.Fatal(err)
	}
	if organizations != 1 || memberships != 1 || admins != 1 || auditEvents != 2 {
		t.Fatalf("bootstrap state: organizations=%d memberships=%d admins=%d audit_events=%d", organizations, memberships, admins, auditEvents)
	}
}
