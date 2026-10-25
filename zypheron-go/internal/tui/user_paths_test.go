package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/config"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/views"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// These tests cover the two paths most people hit: the TUI alone, and the TUI
// with a paired desktop. The desktop call is a stub. Nothing here writes
// ~/.zypheron/config.json.

func TestPairedControlsFocusIDEWithoutChangingCLIModel(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	model.confirmedModelIdx = model.modelSelector.SelectedIndex()
	start := model.modelSelector.SelectedModel()
	calls := 0
	model.openIDEControls = func() error {
		calls++
		return nil
	}
	model.persistModel = func(string) error {
		t.Fatal("paired controls persisted a CLI model")
		return nil
	}

	for _, run := range []struct {
		name string
		act  func(Model) (Model, tea.Cmd)
	}{
		{"tab", func(m Model) (Model, tea.Cmd) { return castUpdate(m.Update(tea.KeyMsg{Type: tea.KeyTab})) }},
		{"chip", func(m Model) (Model, tea.Cmd) {
			return castUpdate(m.Update(leftClick(m.modelChipX(), m.dashboardParts().layout().bottomY())))
		}},
		{"upgrade", func(m Model) (Model, tea.Cmd) { return m, m.handleCommand("/upgrade") }},
	} {
		t.Run(run.name, func(t *testing.T) {
			before := calls
			next, cmd := run.act(model)
			if cmd == nil {
				t.Fatal("missing IDE focus command")
			}
			if next.showSettings || next.modelSelector.IsOpen() {
				t.Fatal("local controls opened before the IDE answered")
			}
			updated, _ := next.Update(cmd())
			got := updated.(Model)
			if calls != before+1 {
				t.Fatalf("IDE calls = %d, want %d", calls, before+1)
			}
			if got.modelSelector.SelectedModel() != start || got.modelSelector.IsOpen() || got.showSettings {
				t.Fatalf("model = %q, open = %v, settings = %v", got.modelSelector.SelectedModel(), got.modelSelector.IsOpen(), got.showSettings)
			}
			if !strings.Contains(got.View(), "Zypheron IDE") {
				t.Fatal("missing IDE confirmation")
			}
			model = got
		})
	}
}

func TestUnpairedUpgradeSaysIDEIsFree(t *testing.T) {
	model := newDashboardTestModel()
	model.handleCommand("/upgrade")
	rendered := model.View()
	if !strings.Contains(rendered, "Zypheron IDE is free.") {
		t.Fatalf("upgrade panel missing the free IDE line:\n%s", rendered)
	}
	if strings.Contains(strings.ToLower(rendered), "beta") {
		t.Fatalf("upgrade panel still mentions beta:\n%s", rendered)
	}
	if model.showSettings || model.modelSelector.IsOpen() {
		t.Fatal("unpaired upgrade opened a control surface")
	}
}

func TestUnpairedCancelDoesNotPersistModel(t *testing.T) {
	model := newDashboardTestModel()
	model.modelSelector.SetIndex(0)
	model.confirmedModelIdx = 0
	saves := 0
	model.persistModel = func(string) error {
		saves++
		return nil
	}

	model.modelSelector.Open()
	model.modelSelector.Move(1)
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	got := updated.(Model)
	if got.modelSelector.IsOpen() || got.modelSelector.SelectedIndex() != 0 || saves != 0 {
		t.Fatalf("after esc: open = %v, index = %d, saves = %d", got.modelSelector.IsOpen(), got.modelSelector.SelectedIndex(), saves)
	}

	got.modelSelector.Open()
	got.modelSelector.Move(2)
	bottomY := got.dashboardParts().layout().bottomY()
	updated, _ = got.Update(leftClick(0, bottomY-1))
	got = updated.(Model)
	if got.modelSelector.IsOpen() || got.modelSelector.SelectedIndex() != 0 || saves != 0 {
		t.Fatalf("after outside click: open = %v, index = %d, saves = %d", got.modelSelector.IsOpen(), got.modelSelector.SelectedIndex(), saves)
	}
}

func TestShiftTabWrapsOpenModelList(t *testing.T) {
	model := newDashboardTestModel()
	model.modelSelector.SetIndex(0)
	model.confirmedModelIdx = 0
	model.modelSelector.Open()
	mode := model.mode

	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	got := updated.(Model)
	if got.mode != mode {
		t.Fatalf("mode changed to %s", got.mode.Label())
	}
	if !got.modelSelector.IsOpen() || got.modelSelector.SelectedIndex() != got.modelSelector.ModelCount()-1 {
		t.Fatalf("open = %v, index = %d", got.modelSelector.IsOpen(), got.modelSelector.SelectedIndex())
	}
}

func TestEnterCommitsHighlightedModelThroughHook(t *testing.T) {
	model := newDashboardTestModel()
	last := model.modelSelector.ModelCount() - 1
	model.modelSelector.SetIndex(last)
	model.confirmedModelIdx = 0
	model.modelSelector.Open()
	var saved string
	model.persistModel = func(name string) error {
		saved = name
		return nil
	}

	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := updated.(Model)
	if got.modelSelector.IsOpen() || saved != views.LocalAIModelLabel || got.modelSelector.SelectedModel() != saved {
		t.Fatalf("open = %v, saved = %q, selected = %q", got.modelSelector.IsOpen(), saved, got.modelSelector.SelectedModel())
	}
	if got.confirmedModelIdx != got.modelSelector.SelectedIndex() {
		t.Fatal("confirmed index did not follow the committed model")
	}
}

func TestUnpairedSettingsStayInPresetsAndUseHook(t *testing.T) {
	cfg := config.Get()
	if cfg == nil {
		t.Fatal("config is not loaded")
	}
	prevPorts := cfg.DefaultPorts
	prevTimeoutSec := cfg.ScanTimeoutSec
	prevTimeout := cfg.ScanTimeout
	prevConc := cfg.MaxConcurrentScans
	prevHistory := cfg.MaxHistoryDays
	prevAuto := cfg.AutoSaveSession
	prevTemp := cfg.AITemperature
	prevAITemp := cfg.AI.Temperature
	t.Cleanup(func() {
		cfg.DefaultPorts = prevPorts
		cfg.ScanTimeoutSec = prevTimeoutSec
		cfg.ScanTimeout = prevTimeout
		cfg.MaxConcurrentScans = prevConc
		cfg.MaxHistoryDays = prevHistory
		cfg.AutoSaveSession = prevAuto
		cfg.AITemperature = prevTemp
		cfg.AI.Temperature = prevAITemp
	})
	cfg.DefaultPorts = "22,80,443,8080,8443"
	cfg.ScanTimeoutSec = 900
	cfg.ScanTimeout = 900 * time.Second
	cfg.MaxConcurrentScans = 20
	cfg.MaxHistoryDays = 365
	cfg.AutoSaveSession = false
	cfg.AITemperature = 1
	cfg.AI.Temperature = 1

	model := newDashboardTestModel()
	model.modelSelector.SetIndex(model.modelSelector.ModelCount() - 1)
	model.confirmedModelIdx = model.modelSelector.SelectedIndex()
	writes := 0
	model.persistSettings = func(*config.Config) error {
		writes++
		return nil
	}
	model.persistModel = func(string) error {
		t.Fatal("stepping past the ends persisted a model")
		return nil
	}
	model.handleCommand("/settings")
	if !model.showSettings {
		t.Fatal("local settings did not open")
	}

	model.adjustSetting(views.SettingPorts, 1)
	model.adjustSetting(views.SettingTimeout, 1)
	model.adjustSetting(views.SettingConcurrency, 1)
	model.adjustSetting(views.SettingHistory, 1)
	model.adjustSetting(views.SettingTemperature, 1)
	model.adjustSetting(views.SettingModel, 1)
	if cfg.DefaultPorts != "22,80,443,8080,8443" || cfg.ScanTimeoutSec != 900 || cfg.MaxConcurrentScans != 20 || cfg.MaxHistoryDays != 365 || cfg.AITemperature != 1 {
		t.Fatalf("preset moved past its end: ports %s timeout %d conc %d history %d temp %v", cfg.DefaultPorts, cfg.ScanTimeoutSec, cfg.MaxConcurrentScans, cfg.MaxHistoryDays, cfg.AITemperature)
	}
	if writes != 0 {
		t.Fatalf("unchanged arrows wrote config %d times", writes)
	}

	model.adjustSetting(views.SettingPorts, -1)
	model.adjustSetting(views.SettingAutosave, 1)
	if cfg.DefaultPorts != "80,443" || !cfg.AutoSaveSession {
		t.Fatalf("ports = %s, autosave = %v", cfg.DefaultPorts, cfg.AutoSaveSession)
	}
	if writes != 2 || model.settings.Notice() != "Saved" {
		t.Fatalf("writes = %d, notice = %q", writes, model.settings.Notice())
	}

	model.persistSettings = func(*config.Config) error { return errSettingsDisk }
	model.adjustSetting(views.SettingAutosave, 1)
	if cfg.AutoSaveSession {
		t.Fatal("failed save left autosave on")
	}
	if model.settings.Notice() != "Saved for this session. Config file was not updated." {
		t.Fatalf("notice = %q", model.settings.Notice())
	}
}

var errSettingsDisk = settingsDiskError{}

type settingsDiskError struct{}

func (settingsDiskError) Error() string { return "disk full" }

func TestSettingsPersistFailureKeepsPanelOpen(t *testing.T) {
	cfg := config.Get()
	if cfg == nil {
		t.Fatal("config is not loaded")
	}
	prevAuto := cfg.AutoSaveSession
	t.Cleanup(func() { cfg.AutoSaveSession = prevAuto })

	model := newDashboardTestModel()
	model.persistSettings = func(*config.Config) error { return errSettingsDisk }
	model.handleCommand("/settings")
	model.adjustSetting(views.SettingAutosave, 1)
	if !model.showSettings {
		t.Fatal("settings closed after a failed save")
	}
	if !strings.Contains(model.View(), "Config file was not updated") {
		t.Fatal("missing in-session save notice")
	}
}

func TestFailedModelFocusOpensLocalList(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	model.openIDEControls = func() error { return errSettingsDisk }

	updated, cmd := castUpdate(model.Update(tea.KeyMsg{Type: tea.KeyTab}))
	if cmd == nil || updated.modelSelector.IsOpen() {
		t.Fatal("local list opened before the IDE answered")
	}
	updated, _ = castUpdate(updated.Update(cmd()))
	if !updated.modelSelector.IsOpen() || updated.showSettings {
		t.Fatalf("open = %v, settings = %v", updated.modelSelector.IsOpen(), updated.showSettings)
	}
	if !strings.Contains(updated.View(), "Using the CLI controls") {
		t.Fatal("missing fallback notice")
	}
}

func TestBlockingPromptIgnoresSettingsAndModelClick(t *testing.T) {
	model := newDashboardTestModel()
	model.showAPIKeyPrompt = true
	cmd := model.handleCommand("/settings")
	if cmd != nil || model.showSettings {
		t.Fatal("settings opened over the API key prompt")
	}
	if !strings.Contains(model.console.View(), "Close the open prompt") {
		t.Fatal("missing prompt warning")
	}

	updated, cmd := castUpdate(model.Update(leftClick(model.modelChipX(), model.dashboardParts().layout().bottomY())))
	if cmd != nil || updated.modelSelector.IsOpen() || updated.showSettings || !updated.showAPIKeyPrompt {
		t.Fatal("model click changed state while the API key prompt was open")
	}
}

func TestHelpClickClosesHelpOnly(t *testing.T) {
	model := newDashboardTestModel()
	model.showHelp = true
	model.confirmedModelIdx = model.modelSelector.SelectedIndex()
	start := model.modelSelector.SelectedModel()

	updated, _ := castUpdate(model.Update(leftClick(model.modelChipX(), model.dashboardParts().layout().bottomY())))
	if updated.showHelp || updated.modelSelector.IsOpen() || updated.modelSelector.SelectedModel() != start {
		t.Fatalf("help = %v, picker = %v, model = %q", updated.showHelp, updated.modelSelector.IsOpen(), updated.modelSelector.SelectedModel())
	}
}

func TestMouseMotionDoesNotOpenControls(t *testing.T) {
	model := newDashboardTestModel()
	updated, cmd := castUpdate(model.Update(tea.MouseMsg{
		X:      model.modelChipX(),
		Y:      model.dashboardParts().layout().bottomY(),
		Action: tea.MouseActionMotion,
		Button: tea.MouseButtonLeft,
	}))
	if cmd != nil || updated.modelSelector.IsOpen() || updated.showSettings {
		t.Fatal("mouse motion opened a control")
	}
}

func TestWheelMovesOpenModelListWithoutSaving(t *testing.T) {
	model := newDashboardTestModel()
	model.modelSelector.SetIndex(0)
	model.confirmedModelIdx = 0
	model.modelSelector.Open()
	saves := 0
	model.persistModel = func(string) error {
		saves++
		return nil
	}

	updated, _ := castUpdate(model.Update(tea.MouseMsg{Button: tea.MouseButtonWheelDown, Action: tea.MouseActionPress}))
	if !updated.modelSelector.IsOpen() || updated.modelSelector.SelectedIndex() != 1 || saves != 0 {
		t.Fatalf("open = %v, index = %d, saves = %d", updated.modelSelector.IsOpen(), updated.modelSelector.SelectedIndex(), saves)
	}
}

func TestOpenModelListFits24RowTerminal(t *testing.T) {
	model := newDashboardTestModel()
	updated, _ := castUpdate(model.Update(tea.WindowSizeMsg{Width: 80, Height: 24}))
	updated, _ = castUpdate(updated.Update(tea.KeyMsg{Type: tea.KeyTab}))
	if !updated.modelSelector.IsOpen() {
		t.Fatal("tab did not open the local model list")
	}
	rendered := updated.View()
	if height := lipgloss.Height(rendered); height > 24 {
		t.Fatalf("open model list is %d rows in a 24-row terminal", height)
	}
	plain := stripANSI(rendered)
	for _, label := range []string{"Claude API", "Grok", "Gemini", "OpenAI API", "Kimi", "local"} {
		if !strings.Contains(plain, label) {
			t.Fatalf("missing %q in the visible model list", label)
		}
	}
}

func TestPairedSettingsStillEditScanDefaults(t *testing.T) {
	cfg := config.Get()
	if cfg == nil {
		t.Fatal("config is not loaded")
	}
	prev := cfg.DefaultPorts
	t.Cleanup(func() { cfg.DefaultPorts = prev })
	cfg.DefaultPorts = "1-1000"

	model := newDashboardTestModel()
	model.skipIDEControls = false
	calls := 0
	model.openIDEControls = func() error {
		calls++
		return nil
	}
	writes := 0
	model.persistSettings = func(got *config.Config) error {
		writes++
		if got.DefaultPorts != "1-65535" {
			t.Fatalf("ports = %s", got.DefaultPorts)
		}
		return nil
	}
	model.handleCommand("/settings")
	model.adjustSetting(views.SettingPorts, 1)
	if !model.showSettings || calls != 0 || writes != 1 {
		t.Fatalf("settings = %v, ide calls = %d, writes = %d", model.showSettings, calls, writes)
	}
}

func TestSecondModelFocusDoesNotNavigateTwice(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	calls := 0
	model.openIDEControls = func() error {
		calls++
		return nil
	}
	updated, cmd := castUpdate(model.Update(tea.KeyMsg{Type: tea.KeyTab}))
	if cmd == nil {
		t.Fatal("first tab did not focus the IDE")
	}
	_, cmd2 := castUpdate(updated.Update(tea.KeyMsg{Type: tea.KeyTab}))
	if cmd2 != nil {
		t.Fatal("second tab started another IDE focus")
	}
	updated, _ = castUpdate(updated.Update(cmd()))
	if calls != 1 || updated.modelSelector.IsOpen() {
		t.Fatalf("calls = %d, picker open = %v", calls, updated.modelSelector.IsOpen())
	}
}

func TestEscDuringIDEFocusIgnoresTheLateResult(t *testing.T) {
	model := newDashboardTestModel()
	model.skipIDEControls = false
	model.openIDEControls = func() error { return errSettingsDisk }
	updated, cmd := castUpdate(model.Update(tea.KeyMsg{Type: tea.KeyTab}))
	if cmd == nil {
		t.Fatal("missing IDE focus")
	}
	updated, _ = castUpdate(updated.Update(tea.KeyMsg{Type: tea.KeyEsc}))
	updated, _ = castUpdate(updated.Update(cmd()))
	if updated.modelSelector.IsOpen() || updated.showSettings {
		t.Fatal("cancelled IDE focus opened the local model list")
	}
}

func TestDesktopStatusCacheAvoidsRepeatProbes(t *testing.T) {
	resetDesktopStatusCache()
	prev := queryDesktopStatus
	t.Cleanup(func() {
		queryDesktopStatus = prev
		resetDesktopStatusCache()
	})
	calls := 0
	queryDesktopStatus = func() (bool, string) {
		calls++
		return false, "down"
	}
	if _, msg := desktopAutoAvailable(); msg != "down" {
		t.Fatalf("status = %s", msg)
	}
	desktopAutoAvailable()
	if calls != 1 {
		t.Fatalf("desktop probes = %d, want 1", calls)
	}
}

func TestSettingsOverlayFillsTerminal(t *testing.T) {
	model := newDashboardTestModel()
	model.handleCommand("/settings")
	height := lipgloss.Height(model.View())
	if height != model.height {
		t.Fatalf("settings view height = %d, terminal = %d", height, model.height)
	}
}

func castUpdate(updated tea.Model, cmd tea.Cmd) (Model, tea.Cmd) {
	return updated.(Model), cmd
}
