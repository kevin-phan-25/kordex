package replayregistry

import "embed"

// Files holds ordered SQL migration scripts for the portable M3 replay registry.
//
//go:embed *.sql
var Files embed.FS
