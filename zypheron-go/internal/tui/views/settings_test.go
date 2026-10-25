package views

import "testing"

func TestSettingsHitMatchesTarget(t *testing.T) {
	panel := NewSettingsPanel([]SettingRow{
		{ID: SettingModel, Label: "AI model", Value: "Claude", Hint: "open the list"},
		{ID: SettingTemperature, Label: "Temperature", Value: "0.5"},
		{ID: SettingAutosave, Label: "Auto-save", Value: "off"},
	})

	for _, kind := range []SettingsHitKind{SettingsHitRow, SettingsHitDec, SettingsHitInc} {
		x, y, ok := panel.Target(1, kind)
		if !ok {
			t.Fatalf("missing target for %d", kind)
		}
		row, got := panel.Hit(x, y)
		if row != 1 || got != kind {
			t.Fatalf("Hit(%d, %d) = %d, %d, want 1, %d", x, y, row, got, kind)
		}
	}
}

func TestStepChoiceAndIntStopAtEnds(t *testing.T) {
	if got := StepChoice(PortChoices, "1-1000", -1); got != "1-1000" {
		t.Fatalf("ports down from first = %s", got)
	}
	if got := StepChoice(PortChoices, "1-1000", 1); got != "1-65535" {
		t.Fatalf("ports up = %s", got)
	}
	if got := StepChoice(PortChoices, "custom", 1); got != PortChoices[0] {
		t.Fatalf("unknown ports = %s", got)
	}
	if got := StepInt(TimeoutChoices, 300, 1); got != 600 {
		t.Fatalf("timeout up = %d", got)
	}
	if got := StepInt(TimeoutChoices, 45, 1); got != 60 {
		t.Fatalf("timeout from 45 = %d", got)
	}
	if got := StepFloat(0.5, 0.1, 0.1, 1, 1); got != 0.6 {
		t.Fatalf("temperature = %v", got)
	}
	if got := StepFloat(0.1, 0.1, 0.1, 1, -1); got != 0.1 {
		t.Fatalf("temperature floor = %v", got)
	}
	if got := StepFloat(1, 0.1, 0.1, 1, 1); got != 1 {
		t.Fatalf("temperature ceiling = %v", got)
	}
}

func TestSettingsHitIgnoresSpacePastTheRow(t *testing.T) {
	panel := NewSettingsPanel([]SettingRow{
		{ID: SettingModel, Label: "AI model", Value: "Claude", Hint: "open the list"},
	})
	_, y, ok := panel.Target(0, SettingsHitRow)
	if !ok {
		t.Fatal("missing model row")
	}
	if row, kind := panel.Hit(200, y); row != -1 || kind != SettingsHitNone {
		t.Fatalf("click past the row = %d, %d", row, kind)
	}
}

func TestSettingsHitIgnoresChrome(t *testing.T) {
	panel := NewSettingsPanel([]SettingRow{
		{ID: SettingModel, Label: "AI model", Value: "Claude", Hint: "open the list"},
	})
	if row, kind := panel.Hit(0, 0); row != -1 || kind != SettingsHitNone {
		t.Fatalf("border hit = %d, %d", row, kind)
	}
	if _, _, ok := panel.Target(4, SettingsHitRow); ok {
		t.Fatal("missing row still produced a target")
	}
}
