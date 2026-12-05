package recoverywitness

import "testing"

func TestMigrationLedgerRejectsMissingUnknownAndModifiedMigrations(t *testing.T) {
	migrations := []migration{{version: 1, checksum: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	cases := []struct {
		name    string
		applied map[int]string
		wantErr bool
	}{
		{name: "exact history", applied: map[int]string{1: migrations[0].checksum}},
		{name: "missing migration", applied: map[int]string{}, wantErr: true},
		{name: "changed migration", applied: map[int]string{1: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, wantErr: true},
		{name: "unknown migration", applied: map[int]string{1: migrations[0].checksum, 2: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyMigrationLedger(migrations, tc.applied)
			if (err != nil) != tc.wantErr {
				t.Fatalf("verifyMigrationLedger() error=%v, wantErr=%t", err, tc.wantErr)
			}
		})
	}
}
