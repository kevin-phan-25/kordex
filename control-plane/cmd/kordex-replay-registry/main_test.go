package main

import (
	"reflect"
	"testing"
)

func TestParseAllowedSubjectsPreservesCommaSeparatedDN(t *testing.T) {
	got, err := parseAllowedSubjects(`["CN=kordex replay client,O=Kordex Labs"]`, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CN=kordex replay client,O=Kordex Labs"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestParseAllowedSubjectsRejectsMalformedOrAmbiguousInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		js   string
		csv  string
	}{
		{name: "both formats", js: `["CN=a"]`, csv: "CN=a"},
		{name: "noncanonical spacing", js: `[ "CN=a" ]`},
		{name: "empty array", js: `[]`},
		{name: "empty subject", js: `[""]`},
		{name: "object not array", js: `{"a":"b"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAllowedSubjects(tc.js, tc.csv); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
