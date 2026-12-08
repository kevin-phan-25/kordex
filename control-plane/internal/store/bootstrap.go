package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// ErrBootstrapAlreadyInitialized means that first-organization provisioning
// was attempted after an organization already existed. This operation is
// intentionally one-shot; subsequent administration uses normal OIDC roles.
var ErrBootstrapAlreadyInitialized = errors.New("initial organization is already provisioned")

// BootstrapFirstOrganization atomically creates the initial organization and
// its first administrator membership. It is intended for the offline
// installation command, before the authenticated management API is exposed.
// It takes an exclusive lock so concurrent organization creation cannot race
// the empty-database check. Both changes are recorded in the organization's
// hash-chained audit history.
func (s *Store) BootstrapFirstOrganization(ctx context.Context, name, subject string) (Organization, error) {
	var org Organization
	if !validBootstrapName(name) || !validBootstrapSubject(subject) {
		return org, errors.New("invalid initial organization or administrator subject")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return org, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "LOCK TABLE organizations IN ACCESS EXCLUSIVE MODE"); err != nil {
		return org, err
	}
	var existing bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM organizations)").Scan(&existing); err != nil {
		return org, err
	}
	if existing {
		return org, ErrBootstrapAlreadyInitialized
	}
	org = Organization{ID: NewID(), Name: name}
	if err = tx.QueryRow(ctx, "INSERT INTO organizations(id,name) VALUES ($1,$2) RETURNING created_at", org.ID, org.Name).Scan(&org.CreatedAt); err != nil {
		return Organization{}, classify(err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO organization_limits(organization_id) VALUES ($1)", org.ID); err != nil {
		return Organization{}, err
	}
	actor := "installer-bootstrap"
	if err = audit(ctx, tx, org.ID, actor, "organization.created", org.ID, NewID()); err != nil {
		return Organization{}, err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO memberships(organization_id,subject,role) VALUES ($1,$2,'administrator')", org.ID, subject); err != nil {
		return Organization{}, classify(err)
	}
	metadata, err := json.Marshal(map[string]string{"subject": subject, "role": "administrator"})
	if err != nil {
		return Organization{}, err
	}
	if err = audit(ctx, tx, org.ID, actor, "membership.updated", org.ID, NewID(), json.RawMessage(metadata)); err != nil {
		return Organization{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Organization{}, err
	}
	return org, nil
}

func validBootstrapName(value string) bool {
	if len(value) < 1 || len(value) > 128 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func validBootstrapSubject(value string) bool {
	if value == "" || len(value) > 255 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
