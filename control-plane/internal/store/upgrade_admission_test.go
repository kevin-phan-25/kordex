package store

import (
	"testing"

	"kordex.local/api/protocol"
)

func TestK3sAdmissionRequiresLocalLifecycleCapability(t *testing.T) {
	for _, test := range []struct {
		name         string
		capabilities protocol.OperatorCapabilities
		want         string
	}{
		{name: "no maintenance RBAC", want: "LocalOperatorRBACIncompleteAtAdmission"},
		{name: "executor is not advertised", capabilities: protocol.OperatorCapabilities{NodeMaintenance: true}, want: "LocalK3sAdapterUnavailableAtAdmission"},
		{name: "executor capability explicitly available", capabilities: protocol.OperatorCapabilities{NodeMaintenance: true, K3sUpgrade: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := missingLocalExecutorCapability(protocol.UpgradeK3s, test.capabilities); got != test.want {
				t.Fatalf("missingLocalExecutorCapability() = %q, want %q", got, test.want)
			}
		})
	}
}
