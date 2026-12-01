package main

import (
	"reflect"
	"testing"
)

func TestParseAllowedSubjectsPreservesCommaSeparatedSubjectFields(t *testing.T) {
	got, err := parseAllowedSubjects(`["CN=kordex trust service,O=Kordex Labs"]`, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CN=kordex trust service,O=Kordex Labs"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("subject identities = %#v, want %#v", got, want)
	}
}

func TestParseAllowedSubjectsRejectsAmbiguousOrMalformedConfiguration(t *testing.T) {
	for _, test := range []struct {
		name string
		json string
		csv  string
	}{
		{name: "both formats", json: `["CN=service"]`, csv: "CN=service"},
		{name: "noncanonical", json: `[ "CN=service" ]`},
		{name: "empty list", json: `[]`},
		{name: "empty identity", json: `[""]`},
		{name: "duplicate object field", json: `{"a":"b","a":"c"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseAllowedSubjects(test.json, test.csv); err == nil {
				t.Fatal("invalid client subject configuration was accepted")
			}
		})
	}
}
