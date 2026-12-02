package main

import "testing"

func TestBuildOperationProjectsBodyFlags(t *testing.T) {
	op := buildOperation("POST", "/v1/scans", rawOperation{
		OperationID: "startScan",
		RequestBody: map[string]any{"required": true},
		XCLI: &XCLI{
			Command: []string{"scans", "start"},
			Flags: []FlagSpec{
				{Name: "target", Type: "string", Required: true},
				{Name: "priority", Type: "int"},
			},
		},
	}, nil)

	if !op.HasBody || len(op.Parameters) != 2 {
		t.Fatalf("body flags not projected: %#v", op)
	}
	if got := op.Parameters[0]; got.In != "body" || got.FlagName != "target" || !got.Required {
		t.Fatalf("required target flag projected incorrectly: %#v", got)
	}
	if got := op.Parameters[1]; got.FlagType != "int" || got.FlagName != "priority" {
		t.Fatalf("integer body flag projected incorrectly: %#v", got)
	}
}
