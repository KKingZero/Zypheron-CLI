package tui

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/config"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/desktopbridge"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/components"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/styles"
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/views"
	tea "github.com/charmbracelet/bubbletea"
)

func (m Model) blockingPrompt() bool {
	return m.showSudoPrompt || m.showAPIKeyPrompt || m.showApprovalPrompt
}

type ideFocusedMsg struct {
	purpose string
	seq     int
	err     error
}

func (m *Model) openSettings() tea.Cmd {
	if m.blockingPrompt() {
		m.console.AppendLog(styles.WarningStyle.Render("Close the open prompt before changing settings."))
		return nil
	}
	m.showHelp = false
	m.slashMenu.Close()
	_ = m.closeModelList()
	m.openLocalSettings()
	return nil
}

// openModelControls opens the IDE model page when the desktop is paired.
// Otherwise it opens the local provider list.
func (m *Model) openModelControls() tea.Cmd {
	if m.blockingPrompt() || m.modelSelector.IsOpen() {
		return nil
	}
	m.showHelp = false
	m.slashMenu.Close()
	m.showSettings = false
	if m.ideControlsAvailable() {
		return m.focusIDE("model")
	}
	return m.openLocalModelList()
}

func (m *Model) openLocalSettings() {
	m.showSettings = true
	m.settings = views.NewSettingsPanel(m.settingRows())
	if cfg := config.Get(); cfg != nil {
		m.settings.SetPath(cfg.GetConfigPath())
	}
}

func (m Model) ideControlsAvailable() bool {
	if m.skipIDEControls {
		return false
	}
	if m.openIDEControls != nil {
		return true
	}
	ok, _ := desktopAutoAvailable()
	return ok
}

func (m *Model) focusIDE(purpose string) tea.Cmd {
	if m.ideFocusPending {
		return nil
	}
	m.ideFocusPending = true
	m.ideFocusSeq++
	seq := m.ideFocusSeq
	opener := m.openIDEControls
	if opener == nil {
		opener = focusDesktopSettings
	}
	return func() tea.Msg {
		return ideFocusedMsg{purpose: purpose, seq: seq, err: opener()}
	}
}

func (m Model) finishIDEFocus(msg ideFocusedMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.ideFocusSeq {
		return m, nil
	}
	m.ideFocusPending = false
	if msg.err != nil {
		m.console.AppendLog(styles.WarningStyle.Render("Zypheron IDE controls are unavailable. Using the CLI controls."))
		if msg.purpose == "model" && !m.blockingPrompt() && !m.showSettings && strings.TrimSpace(m.input.Value()) == "" {
			return m, m.openLocalModelList()
		}
		return m, nil
	}
	if !m.showSettings {
		m.modelSelector.Close()
	}
	m.console.AppendLog(styles.SuccessStyle.Render("Opened model and settings controls in Zypheron IDE."))
	return m, m.reflowDashboard()
}

// focusDesktopSettings asks the connected IDE to show its Settings page.
// That page already has the model list, API keys, and account controls.
func focusDesktopSettings() error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	ep, err := desktopbridge.LoadEndpoint()
	if err != nil {
		return err
	}
	if _, err := desktopbridge.Handshake(ctx, ep); err != nil {
		return err
	}
	client, err := desktopbridge.NewClient(ep)
	if err != nil {
		return err
	}
	resp, err := client.Do(ctx, "POST", "/v1/workspace/navigate", map[string]string{"route": "/settings"})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("desktop settings: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (m *Model) reloadSettings(notice string) {
	cursor := m.settings.Cursor()
	m.settings = views.NewSettingsPanel(m.settingRows())
	if cfg := config.Get(); cfg != nil {
		m.settings.SetPath(cfg.GetConfigPath())
	}
	m.settings.SetCursor(cursor)
	m.settings.SetNotice(notice)
}

func effectiveTemperature(cfg *config.Config) float64 {
	if cfg == nil {
		return 0.7
	}
	if cfg.AITemperature != 0 {
		return cfg.AITemperature
	}
	if cfg.AI.Temperature != 0 {
		return cfg.AI.Temperature
	}
	return 0.7
}

func (m Model) settingRows() []views.SettingRow {
	cfg := config.Get()
	ports := "1-1000"
	timeout := 300
	conc := 10
	history := 30
	autosave := "off"
	if cfg != nil {
		if cfg.DefaultPorts != "" {
			ports = cfg.DefaultPorts
		}
		if cfg.ScanTimeoutSec != 0 {
			timeout = cfg.ScanTimeoutSec
		} else if sec := int(cfg.ScanTimeout.Seconds()); sec != 0 {
			timeout = sec
		}
		if cfg.MaxConcurrentScans != 0 {
			conc = cfg.MaxConcurrentScans
		}
		if cfg.MaxHistoryDays != 0 {
			history = cfg.MaxHistoryDays
		}
		if cfg.AutoSaveSession {
			autosave = "on"
		}
	}
	return []views.SettingRow{
		{ID: views.SettingModel, Label: "AI model", Value: m.modelSelector.SelectedModel(), Hint: "Enter or click the row to open the model list"},
		{ID: views.SettingTemperature, Label: "Temperature", Value: fmt.Sprintf("%.1f", effectiveTemperature(cfg)), Hint: "Higher is more varied. Range 0.1 to 1.0"},
		{ID: views.SettingPorts, Label: "Default ports", Value: ports, Hint: "Port set used when a scan does not name ports"},
		{ID: views.SettingTimeout, Label: "Scan timeout", Value: fmt.Sprintf("%ds", timeout), Hint: "How long a scan may run"},
		{ID: views.SettingConcurrency, Label: "Max concurrent", Value: fmt.Sprintf("%d", conc), Hint: "How many scans may run at once"},
		{ID: views.SettingAutosave, Label: "Auto-save", Value: autosave, Hint: "Save the session when it changes"},
		{ID: views.SettingHistory, Label: "History", Value: fmt.Sprintf("%d days", history), Hint: "How long session history is kept"},
	}
}

func (m *Model) writeSettings(cfg *config.Config) error {
	if m.persistSettings != nil {
		return m.persistSettings(cfg)
	}
	return cfg.Save()
}

func (m *Model) adjustSetting(id views.SettingID, dir int) tea.Cmd {
	if dir == 0 {
		return nil
	}
	cfg := config.Get()
	if cfg == nil {
		return nil
	}
	switch id {
	case views.SettingModel:
		count := m.modelSelector.ModelCount()
		if count == 0 {
			return nil
		}
		next := m.modelSelector.SelectedIndex() + dir
		if next < 0 || next >= count {
			return nil
		}
		return m.chooseModel(next)
	case views.SettingTemperature:
		current := effectiveTemperature(cfg)
		next := views.StepFloat(current, 0.1, 0.1, 1, dir)
		if next == current {
			return nil
		}
		cfg.AITemperature = next
		cfg.AI.Temperature = next
	case views.SettingPorts:
		current := cfg.DefaultPorts
		if current == "" {
			current = "1-1000"
		}
		next := views.StepChoice(views.PortChoices, current, dir)
		if next == current {
			return nil
		}
		cfg.DefaultPorts = next
	case views.SettingTimeout:
		current := cfg.ScanTimeoutSec
		if current == 0 {
			current = int(cfg.ScanTimeout.Seconds())
		}
		if current == 0 {
			current = 300
		}
		next := views.StepInt(views.TimeoutChoices, current, dir)
		if next == current {
			return nil
		}
		cfg.ScanTimeoutSec = next
		cfg.ScanTimeout = time.Duration(next) * time.Second
	case views.SettingConcurrency:
		current := cfg.MaxConcurrentScans
		if current == 0 {
			current = 10
		}
		next := views.StepInt(views.ConcurrencyChoices, current, dir)
		if next == current {
			return nil
		}
		cfg.MaxConcurrentScans = next
	case views.SettingAutosave:
		cfg.AutoSaveSession = !cfg.AutoSaveSession
	case views.SettingHistory:
		current := cfg.MaxHistoryDays
		if current == 0 {
			current = 30
		}
		next := views.StepInt(views.HistoryChoices, current, dir)
		if next == current {
			return nil
		}
		cfg.MaxHistoryDays = next
	default:
		return nil
	}
	if err := m.writeSettings(cfg); err != nil {
		m.reloadSettings("Saved for this session. Config file was not updated.")
		m.console.AppendLog(styles.WarningStyle.Render(fmt.Sprintf("Saved setting in-session, but failed to persist: %v", err)))
		return nil
	}
	m.reloadSettings("Saved")
	return nil
}

func (m Model) handleSettingsKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.Type {
	case tea.KeyEsc:
		m.showSettings = false
		return m, nil
	case tea.KeyUp:
		m.settings.Move(-1)
		return m, nil
	case tea.KeyDown:
		m.settings.Move(1)
		return m, nil
	case tea.KeyLeft:
		return m.adjustSelectedSetting(-1)
	case tea.KeyRight:
		return m.adjustSelectedSetting(1)
	case tea.KeyEnter, tea.KeyTab:
		id, ok := m.settings.RowID(m.settings.Cursor())
		if !ok {
			return m, nil
		}
		if id == views.SettingModel {
			return m, m.openModelControls()
		}
		return m.adjustSelectedSetting(1)
	case tea.KeyRunes:
		if len(k.Runes) != 1 {
			return m, nil
		}
		switch k.Runes[0] {
		case 'k':
			m.settings.Move(-1)
		case 'j':
			m.settings.Move(1)
		case 'h':
			return m.adjustSelectedSetting(-1)
		case 'l':
			return m.adjustSelectedSetting(1)
		}
	}
	return m, nil
}

func (m Model) adjustSelectedSetting(dir int) (tea.Model, tea.Cmd) {
	id, ok := m.settings.RowID(m.settings.Cursor())
	if !ok {
		return m, nil
	}
	cmd := m.adjustSetting(id, dir)
	return m, cmd
}

func (m *Model) chooseModel(idx int) tea.Cmd {
	if idx < 0 || idx >= m.modelSelector.ModelCount() {
		return nil
	}
	m.modelSelector.SetIndex(idx)
	selectedModel := m.modelSelector.SelectedModel()
	if views.ModelRequiresAPIKey(selectedModel) && !m.hasAPIKeyForModel(selectedModel) {
		credentialProvider := views.ModelToCredentialProvider(selectedModel)
		m.apiKeyPrompt = components.NewAPIKeyPrompt(
			credentialProvider,
			views.CredentialProviderLabel(credentialProvider),
			selectedModel,
			m.width,
			m.height,
		)
		m.showAPIKeyPrompt = true
		m.showSettings = false
		m.pendingModelIdx = idx
		return tea.Batch(m.apiKeyPrompt.Init(), m.closeModelList())
	}
	reflow := m.closeModelList()
	if err := m.confirmModelSelection(idx); err != nil {
		if m.showSettings {
			m.reloadSettings("Saved for this session. Config file was not updated.")
		}
		return reflow
	}
	if m.showSettings {
		m.reloadSettings("Saved " + selectedModel)
	}
	return reflow
}

func (m *Model) runSlashCommand(selected string) tea.Cmd {
	m.slashMenu.Close()
	if selected == "" {
		return nil
	}
	selectedItem, _ := views.SlashMenuItemByCommand(selected)
	if selectedItem.NeedsArgs {
		m.input.SetValue(selected + " ")
		return nil
	}
	m.input.Reset()
	return m.handleCommand(selected)
}
