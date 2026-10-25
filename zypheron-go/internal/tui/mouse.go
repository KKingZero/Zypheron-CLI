package tui

import (
	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/views"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type dashboardParts struct {
	header  string
	main    string
	summary string
	menu    string
	input   string
	bottom  string
}

type dashboardLayout struct {
	headerH  int
	mainH    int
	summaryH int
	menuH    int
	inputH   int
	bottomH  int
}

func (p dashboardParts) view() string {
	parts := []string{p.header, p.main, p.summary}
	if p.menu != "" {
		parts = append(parts, p.menu)
	}
	parts = append(parts, p.input, p.bottom)
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (p dashboardParts) layout() dashboardLayout {
	menuH := 0
	if p.menu != "" {
		menuH = lipgloss.Height(p.menu)
	}
	return dashboardLayout{
		headerH:  lipgloss.Height(p.header),
		mainH:    lipgloss.Height(p.main),
		summaryH: lipgloss.Height(p.summary),
		menuH:    menuH,
		inputH:   lipgloss.Height(p.input),
		bottomH:  lipgloss.Height(p.bottom),
	}
}

func (l dashboardLayout) menuY() int {
	return l.headerH + l.mainH + l.summaryH
}

func (l dashboardLayout) inputY() int {
	return l.menuY() + l.menuH
}

func (l dashboardLayout) bottomY() int {
	return l.inputY() + l.inputH
}

func (m Model) dashboardParts() dashboardParts {
	menu := ""
	if m.slashMenu.IsOpen() {
		menu = m.slashMenu.View()
	}
	return dashboardParts{
		header:  m.header.View(),
		main:    m.mainView(),
		summary: m.summary.View(),
		menu:    menu,
		input:   m.renderModeInput(),
		bottom:  m.renderBottomBar(),
	}
}

func (m Model) mainView() string {
	if m.showRawOutput && (m.scanActive || m.scanProgress.IsActive()) {
		return m.scanProgress.RenderRawOutputView()
	}
	if m.scanActive || m.scanProgress.IsActive() {
		return m.scanProgress.View()
	}
	if m.console.IsEmpty() && m.showTabContext {
		return m.renderTabContextPanel()
	}
	return m.console.View()
}

// placedOrigin matches lipgloss center alignment. Extra space goes to the right and the bottom.
func placedOrigin(boxW, boxH, contentW, contentH int) (int, int) {
	x := boxW - contentW
	y := boxH - contentH
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	return x / 2, y / 2
}

func isLeftClick(msg tea.MouseMsg) bool {
	return msg.Action == tea.MouseActionPress && msg.Button == tea.MouseButtonLeft
}

func isWheel(msg tea.MouseMsg) bool {
	switch msg.Button {
	case tea.MouseButtonWheelUp, tea.MouseButtonWheelDown, tea.MouseButtonWheelLeft, tea.MouseButtonWheelRight:
		return true
	default:
		return false
	}
}

func (m Model) handleMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if msg.Action != tea.MouseActionPress && !isWheel(msg) {
		return m, nil
	}
	if m.quitting || m.state == stateSplash || m.blockingPrompt() {
		return m, nil
	}
	if m.showHelp {
		if isLeftClick(msg) {
			m.showHelp = false
		}
		return m, nil
	}
	if m.showSettings {
		return m.handleSettingsMouse(msg)
	}
	if m.modelSelector.IsOpen() {
		return m.handleModelMouse(msg)
	}
	if isWheel(msg) {
		var cmd tea.Cmd
		m.console, cmd = m.console.Update(msg)
		return m, cmd
	}
	if !isLeftClick(msg) {
		return m, nil
	}

	parts := m.dashboardParts()
	layout := parts.layout()

	if layout.menuH > 0 && msg.Y >= layout.menuY() && msg.Y < layout.menuY()+layout.menuH {
		if command, ok := m.slashMenu.HitCommand(msg.Y - layout.menuY()); ok {
			cmd := m.runSlashCommand(command)
			return m, cmd
		}
		m.slashMenu.Close()
	}

	if msg.Y >= 0 && msg.Y < layout.headerH {
		if id, ok := m.header.TabAt(msg.X); ok {
			m.slashMenu.Close()
			m.header = m.header.Update(id)
			m.showTabContext = true
			return m, nil
		}
	}

	if msg.Y == layout.inputY()+1 {
		if mode, ok := m.modeAt(msg.X - 2); ok {
			m.slashMenu.Close()
			m.setInteractionMode(mode)
			return m, nil
		}
	}

	if msg.Y == layout.bottomY() && msg.X >= m.modelChipX() {
		m.slashMenu.Close()
		return m, m.openModelControls()
	}

	if m.slashMenu.IsOpen() {
		m.slashMenu.Close()
	}
	return m, nil
}

func (m Model) handleSettingsMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if isWheel(msg) {
		if msg.Button == tea.MouseButtonWheelUp {
			m.settings.Move(-1)
		} else if msg.Button == tea.MouseButtonWheelDown {
			m.settings.Move(1)
		}
		return m, nil
	}
	if !isLeftClick(msg) {
		return m, nil
	}
	panel := m.settings.View()
	panelW := lipgloss.Width(panel)
	panelH := lipgloss.Height(panel)
	originX, originY := placedOrigin(m.width, m.height, panelW, panelH)
	if msg.X < originX || msg.Y < originY || msg.X >= originX+panelW || msg.Y >= originY+panelH {
		m.showSettings = false
		return m, nil
	}
	row, kind := m.settings.Hit(msg.X-originX, msg.Y-originY)
	id, ok := m.settings.RowID(row)
	if !ok || kind == views.SettingsHitNone {
		return m, nil
	}
	switch kind {
	case views.SettingsHitDec:
		return m.adjustSelectedRow(id, -1)
	case views.SettingsHitInc:
		return m.adjustSelectedRow(id, 1)
	default:
		m.settings.SetCursor(row)
		if id == views.SettingModel {
			return m, m.openModelControls()
		}
		return m, nil
	}
}

func (m Model) adjustSelectedRow(id views.SettingID, dir int) (tea.Model, tea.Cmd) {
	cmd := m.adjustSetting(id, dir)
	return m, cmd
}

func (m Model) handleModelMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if isWheel(msg) {
		if msg.Button == tea.MouseButtonWheelUp {
			m.modelSelector.Move(-1)
		} else if msg.Button == tea.MouseButtonWheelDown {
			m.modelSelector.Move(1)
		}
		return m, nil
	}
	if !isLeftClick(msg) {
		return m, nil
	}
	layout := m.dashboardParts().layout()
	if msg.Y < layout.bottomY() || msg.Y >= layout.bottomY()+layout.bottomH {
		m.modelSelector.SetIndex(m.confirmedModelIdx)
		return m, m.closeModelList()
	}
	if msg.X < 0 || msg.X >= lipgloss.Width(m.modelSelector.View()) {
		return m, nil
	}
	idx, ok := m.modelSelector.RowAt(msg.Y - layout.bottomY())
	if !ok {
		return m, nil
	}
	cmd := m.chooseModel(idx)
	return m, cmd
}
