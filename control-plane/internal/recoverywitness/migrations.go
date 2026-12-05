package recoverywitness

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

type migration struct {
	version  int
	name     string
	sql      string
	checksum string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read recovery witness migrations: %w", err)
	}
	var migrations []migration
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("invalid recovery witness migration filename %q", entry.Name())
		}
		version, err := strconv.Atoi(prefix)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("invalid recovery witness migration version in %q", entry.Name())
		}
		data, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read recovery witness migration %q: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(data)
		migrations = append(migrations, migration{version: version, name: entry.Name(), sql: string(data), checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].version < migrations[j].version })
	for i := 1; i < len(migrations); i++ {
		if migrations[i-1].version == migrations[i].version {
			return nil, fmt.Errorf("duplicate recovery witness migration version %d", migrations[i].version)
		}
	}
	if len(migrations) == 0 {
		return nil, fmt.Errorf("no recovery witness database migrations are embedded")
	}
	return migrations, nil
}

func verifyMigrationLedger(migrations []migration, applied map[int]string) error {
	known := make(map[int]string, len(migrations))
	for _, migration := range migrations {
		known[migration.version] = migration.checksum
	}
	for version, checksum := range applied {
		expected, ok := known[version]
		if !ok || checksum != expected {
			return fmt.Errorf("recovery witness database has unknown or modified migration %d", version)
		}
	}
	for version, expected := range known {
		if actual, ok := applied[version]; !ok || actual != expected {
			return fmt.Errorf("recovery witness database is missing or has modified migration %d", version)
		}
	}
	return nil
}
