// Package trustauthority embeds migrations for the independent trust-state
// recovery authority database.
package trustauthority

import "embed"

// Files contains ordered recovery-authority migrations.
//
//go:embed *.sql
var Files embed.FS
