package tui

import (
	"strings"
	"testing"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/config"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/views"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func stripANSI(s string) string {
	var b strings.Builder
	skipping := false
	for _, r := range s {
		if r == '\x1b' {
			skipping = true
			continue
		}
		if skipping {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				skipping = false
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func visualColumn(line, needle string) int {
	plain := stripANSI(line)
	idx := strings.Index(plain, needle)
	if idx < 0 {
		return -1
	}
	return lipgloss.Width(plain[:idx])
}

func TestClickTargetsMatchRenderedDashboard(t *testing.T) {
	model := newDashboardTestModel()
	lines := strings.Split(model.View(), "\n")

	headerCol := visualColumn(lines[0], "[R]")
	origin, ok := model.header.TabOrigin("recon")
	if !ok || headerCol != origin {
		t.Fatalf("recon tab column = %d, origin = %d, ok = %v, line = %q", headerCol, origin, ok, stripANSI(lines[0]))
	}

	input := strings.Split(model.renderModeInput(), "\n")
	if len(input) < 2 {
		t.Fatalf("mode input too short:\n%s", model.renderModeInput())
	}
	planCol := visualColumn(input[1], "Plan")
	planX, planY, ok := model.modeTabOrigin(modePlan)
	if !ok || planCol != planX {
		t.Fatalf("plan column = %d, origin x = %d, line = %q", planCol, planX, stripANSI(input[1]))
	}
	if planY >= len(lines) || visualColumn(lines[planY], "Plan") < 0 {
		t.Fatalf("plan row y = %d is not the mode row", planY)
	}

	chipY := -1
	for i, line := range lines {
		if strings.Contains(stripANSI(line), "Model:") {
			chipY = i
		}
	}
	if chipY != model.dashboardParts().layout().bottomY() {
		t.Fatalf("model chip line = %d, layout bottom = %d", chipY, model.dashboardParts().layout().bottomY())
	}
	if visualColumn(lines[chipY], "Model:") != model.modelChipX() {
		t.Fatalf("Model: column = %d, chip x = %d, line = %q", visualColumn(lines[chipY], "Model:"), model.modelChipX(), stripANSI(lines[chipY]))
	}
}

func TestMouseClicksDriveTabsModesAndModelList(t *testing.T) {
	model := newDashboardTestModel()
	model.confirmedModelIdx = 0
	model.persistModel = func(string) error { return nil }

	reconX, _ := model.header.TabOrigin("recon")
	updated, _ := model.Update(leftClick(reconX, 0))
	model = updated.(Model)
	if model.header.ActiveTab != "recon" || !model.showTabContext {
		t.Fatalf("header = %q, context = %v", model.header.ActiveTab, model.showTabContext)
	}

	planX, planY, ok := model.modeTabOrigin(modePlan)
	if !ok {
		t.Fatal("missing plan tab")
	}
	updated, _ = model.Update(leftClick(planX, planY))
	model = updated.(Model)
	if model.mode != modePlan {
		t.Fatalf("mode = %s, want Plan", model.mode.Label())
	}

	chipX := model.modelChipX()
	chipY := model.dashboardParts().layout().bottomY()
	updated, _ = model.Update(leftClick(chipX, chipY))
	model = updated.(Model)
	if !model.modelSelector.IsOpen() {
		t.Fatal("clicking the model chip did not open the list")
	}

	lines := strings.Split(model.View(), "\n")
	localY := -1
	bottomY := model.dashboardParts().layout().bottomY()
	for i := bottomY; i < len(lines); i++ {
		plain := stripANSI(lines[i])
		if strings.Contains(plain, "local") && !strings.Contains(plain, "local ai") {
			localY = i - bottomY
			break
		}
	}
	idx, ok := model.modelSelector.RowAt(localY)
	if !ok || idx != model.modelSelector.ModelCount()-1 {
		t.Fatalf("RowAt(%d) = %d, %v", localY, idx, ok)
	}
	updated, _ = model.Update(leftClick(2, bottomY+localY))
	model = updated.(Model)
	if model.modelSelector.IsOpen() {
		t.Fatal("clicking a model should close the list")
	}
	if model.modelSelector.SelectedModel() != views.LocalAIModelLabel {
		t.Fatalf("selected model = %q", model.modelSelector.SelectedModel())
	}
}

func TestNumberKeySelectsModel(t *testing.T) {
	model := newDashboardTestModel()
	model.confirmedModelIdx = model.modelSelector.SelectedIndex()
	model.modelSelector.Open()
	model.persistModel = func(name string) error {
		if name != views.LocalAIModelLabel {
			t.Fatalf("persisted %q", name)
		}
		return nil
	}

	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'6'}})
	got := updated.(Model)
	if got.modelSelector.SelectedModel() != views.LocalAIModelLabel || got.modelSelector.IsOpen() {
		t.Fatalf("model = %q, open = %v", got.modelSelector.SelectedModel(), got.modelSelector.IsOpen())
	}
}

func TestSettingsPanelEditsTemperatureWithMouse(t *testing.T) {
	cfg := config.Get()
	prevTemp := cfg.AITemperature
	prevAI := cfg.AI.Temperature
	t.Cleanup(func() {
		cfg.AITemperature = prevTemp
		cfg.AI.Temperature = prevAI
	})
	cfg.AITemperature = 0.5
	cfg.AI.Temperature = 0.5

	model := newDashboardTestModel()
	var saved float64
	model.persistSettings = func(got *config.Config) error {
		saved = got.AITemperature
		return nil
	}
	model.handleCommand("/settings")
	if !model.showSettings || !strings.Contains(model.View(), "Temperature") {
		t.Fatalf("settings did not open:\n%s", model.View())
	}

	row := -1
	for i := 0; ; i++ {
		id, ok := model.settings.RowID(i)
		if !ok {
			break
		}
		if id == views.SettingTemperature {
			row = i
		}
	}
	localX, localY, ok := model.settings.Target(row, views.SettingsHitInc)
	if !ok {
		t.Fatal("missing temperature increase target")
	}
	panel := model.settings.View()
	originX, originY := placedOrigin(model.width, model.height, lipgloss.Width(panel), lipgloss.Height(panel))

	updated, _ := model.Update(leftClick(originX+localX, originY+localY))
	got := updated.(Model)
	if saved != 0.6 {
		t.Fatalf("saved temperature = %v, want 0.6", saved)
	}
	if !got.showSettings || got.settings.Notice() != "Saved" {
		t.Fatalf("settings open = %v, notice = %q", got.showSettings, got.settings.Notice())
	}
}

func TestWheelScrollsConsole(t *testing.T) {
	model := newDashboardTestModel()
	for i := 0; i < 40; i++ {
		model.console.AppendLog("scan output line")
	}
	before := model.console.YOffset()
	if before == 0 {
		t.Fatal("console was not scrollable")
	}

	updated, _ := model.Update(tea.MouseMsg{
		Button: tea.MouseButtonWheelUp,
		Action: tea.MouseActionPress,
	})
	after := updated.(Model).console.YOffset()
	if after >= before {
		t.Fatalf("offset after wheel up = %d, before = %d", after, before)
	}
}

func TestSettingsOpensIDEControlsWhenConnected(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	opened := false
	model.openIDEControls = func() error {
		opened = true
		return nil
	}

	updated, cmd := model.Update(tea.KeyMsg{Type: tea.KeyTab})
	got := updated.(Model)
	if got.modelSelector.IsOpen() {
		t.Fatal("connected desktop should not open the local model list")
	}
	if cmd == nil {
		t.Fatal("missing IDE focus command")
	}
	updated, _ = got.Update(cmd())
	got = updated.(Model)
	if !opened {
		t.Fatal("IDE settings were not opened")
	}
	if got.modelSelector.IsOpen() || got.showSettings {
		t.Fatal("local controls opened after the IDE accepted the request")
	}
	if !strings.Contains(got.View(), "Zypheron IDE") {
		t.Fatal("missing confirmation that the IDE controls opened")
	}
}

func TestSettingsStaysLocalWhenIDEIsConnected(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	calls := 0
	model.openIDEControls = func() error {
		calls++
		return nil
	}

	cmd := model.handleCommand("/settings")
	if cmd != nil || !model.showSettings || calls != 0 {
		t.Fatalf("settings open = %v, ide calls = %d", model.showSettings, calls)
	}
	if !strings.Contains(model.View(), "Default ports") {
		t.Fatal("local scan defaults are missing from settings")
	}
}

func TestSlashMenuClickFillsCommand(t *testing.T) {
	model := newDashboardTestModel()
	model.slashMenu.Open("/")
	lines := strings.Split(model.View(), "\n")
	layout := model.dashboardParts().layout()
	menuY := layout.menuY()
	targetY := -1
	for i := menuY; i < menuY+layout.menuH && i < len(lines); i++ {
		plain := stripANSI(lines[i])
		if strings.Contains(plain, "/scan") && strings.Contains(plain, "Start a security scan") && !strings.Contains(plain, "<target>") {
			targetY = i
			break
		}
	}
	if targetY < 0 {
		t.Fatal("slash menu did not render /scan")
	}

	updated, _ := model.Update(leftClick(4, targetY))
	got := updated.(Model)
	if got.slashMenu.IsOpen() {
		t.Fatal("menu stayed open after a click")
	}
	if got.input.Value() != "/scan " {
		t.Fatalf("input = %q, want %q (menu y %d, click y %d)", got.input.Value(), "/scan ", menuY, targetY)
	}
}

func leftClick(x, y int) tea.MouseMsg {
	return tea.MouseMsg{X: x, Y: y, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress}
}
