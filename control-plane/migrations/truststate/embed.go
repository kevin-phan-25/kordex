// Package truststate embeds the immutable PostgreSQL migrations for the
// portable Kordex reference trust-state v2 service.
package truststate

import "embed"

// Files embeds ordered SQL migrations for trust-state v2 storage.
//
//go:embed *.sql
var Files embed.FS
