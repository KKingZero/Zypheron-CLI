package views

import (
	"fmt"
	"math"
	"strings"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/styles"
	"github.com/charmbracelet/lipgloss"
)

// SettingID identifies one editable settings row.
type SettingID int

const (
	SettingModel SettingID = iota
	SettingTemperature
	SettingPorts
	SettingTimeout
	SettingConcurrency
	SettingAutosave
	SettingHistory
)

// SettingsHitKind is what a click did inside the settings panel.
type SettingsHitKind int

const (
	SettingsHitNone SettingsHitKind = iota
	SettingsHitRow
	SettingsHitDec
	SettingsHitInc
)

// SettingRow is one line in the settings panel.
type SettingRow struct {
	ID    SettingID
	Label string
	Value string
	Hint  string
}

// PortChoices, TimeoutChoices, ConcurrencyChoices, and HistoryChoices are the
// values the settings panel cycles through.
var (
	PortChoices        = []string{"1-1000", "1-65535", "80,443", "22,80,443,8080,8443"}
	TimeoutChoices     = []int{30, 60, 120, 300, 600, 900}
	ConcurrencyChoices = []int{1, 2, 5, 10, 20}
	HistoryChoices     = []int{7, 14, 30, 90, 365}
)

// SettingsPanel is the interactive /settings overlay.
type SettingsPanel struct {
	rows   []SettingRow
	cursor int
	notice string
	path   string
}

type settingsLine struct {
	plain string
	text  string
	row   int
}

// NewSettingsPanel builds a panel. Rows are shown in the order given.
func NewSettingsPanel(rows []SettingRow) SettingsPanel {
	return SettingsPanel{
		rows: rows,
		path: "~/.zypheron/config.json",
	}
}

func (p *SettingsPanel) SetPath(path string) {
	path = strings.TrimSpace(path)
	if path != "" {
		p.path = path
	}
}

func (p *SettingsPanel) SetNotice(notice string) {
	p.notice = notice
}

func (p SettingsPanel) Notice() string {
	return p.notice
}

func (p SettingsPanel) Cursor() int {
	return p.cursor
}

func (p *SettingsPanel) SetCursor(i int) {
	if len(p.rows) == 0 {
		p.cursor = 0
		return
	}
	if i < 0 {
		i = 0
	}
	if i >= len(p.rows) {
		i = len(p.rows) - 1
	}
	p.cursor = i
}

func (p *SettingsPanel) Move(delta int) {
	p.SetCursor(p.cursor + delta)
}

func (p SettingsPanel) RowID(i int) (SettingID, bool) {
	if i < 0 || i >= len(p.rows) {
		return 0, false
	}
	return p.rows[i].ID, true
}

func (p SettingsPanel) hintText() string {
	if p.cursor >= 0 && p.cursor < len(p.rows) && p.rows[p.cursor].Hint != "" {
		return p.rows[p.cursor].Hint
	}
	return "Up/down selects    left/right or the arrows change    Esc closes"
}

func settingsRowText(label, value string) string {
	return fmt.Sprintf("  %-16s  %-22s  ‹ ›", label, value)
}

func (p SettingsPanel) content() []settingsLine {
	lines := []settingsLine{
		{plain: "Settings", text: styles.KeyStyle.Render("Settings"), row: -1},
		{plain: p.hintText(), text: styles.MutedStyle.Render(p.hintText()), row: -1},
		{plain: "", text: "", row: -1},
	}
	for i, row := range p.rows {
		plain := settingsRowText(row.Label, row.Value)
		text := plain
		if i == p.cursor {
			text = lipgloss.NewStyle().
				Foreground(styles.ColorBg).
				Background(styles.ColorAccent).
				Bold(true).
				Render(plain)
		} else {
			text = styles.MutedStyle.Render(plain)
		}
		lines = append(lines, settingsLine{plain: plain, text: text, row: i})
	}
	lines = append(lines, settingsLine{row: -1})
	if p.notice != "" {
		lines = append(lines, settingsLine{
			plain: p.notice,
			text:  styles.SuccessStyle.Render(p.notice),
			row:   -1,
		})
	}
	pathLine := "Saves to " + p.path
	lines = append(lines, settingsLine{
		plain: pathLine,
		text:  styles.MutedStyle.Render(pathLine),
		row:   -1,
	})
	return lines
}

// Hit maps a coordinate inside the bordered panel to a row action.
// The right side of a row is the decrease and increase arrows.
func (p SettingsPanel) Hit(localX, localY int) (int, SettingsHitKind) {
	lines := p.content()
	contentY := localY - 1
	if contentY < 0 || contentY >= len(lines) {
		return -1, SettingsHitNone
	}
	line := lines[contentY]
	if line.row < 0 {
		return -1, SettingsHitNone
	}
	contentX := localX - 2
	width := lipgloss.Width(line.plain)
	if width <= 0 || contentX < 0 {
		return -1, SettingsHitNone
	}
	if contentX >= width {
		return -1, SettingsHitNone
	}
	incCol := width - 1
	decCol := width - 3
	if contentX >= incCol && contentX <= incCol+1 {
		return line.row, SettingsHitInc
	}
	if contentX >= decCol-1 && contentX <= decCol {
		return line.row, SettingsHitDec
	}
	return line.row, SettingsHitRow
}

// Target is the inverse of Hit, used so clicks land on the same cells Hit reports.
func (p SettingsPanel) Target(row int, kind SettingsHitKind) (int, int, bool) {
	lines := p.content()
	for i, line := range lines {
		if line.row != row {
			continue
		}
		y := i + 1
		width := lipgloss.Width(line.plain)
		switch kind {
		case SettingsHitInc:
			return 2 + width - 1, y, true
		case SettingsHitDec:
			return 2 + width - 3, y, true
		case SettingsHitRow:
			return 4, y, true
		default:
			return 0, 0, false
		}
	}
	return 0, 0, false
}

func (p SettingsPanel) View() string {
	lines := p.content()
	rendered := make([]string, len(lines))
	for i, line := range lines {
		rendered[i] = line.text
	}
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(styles.ColorAccent).
		Padding(0, 1).
		Render(strings.Join(rendered, "\n"))
}

// StepChoice moves through options and stops at the ends.
// An unknown current value jumps to the nearest end in the requested direction.
func StepChoice(options []string, current string, dir int) string {
	if len(options) == 0 || dir == 0 {
		return current
	}
	idx := -1
	for i, opt := range options {
		if opt == current {
			idx = i
			break
		}
	}
	if idx < 0 {
		if dir < 0 {
			return options[len(options)-1]
		}
		return options[0]
	}
	idx += dir
	if idx < 0 {
		return options[0]
	}
	if idx >= len(options) {
		return options[len(options)-1]
	}
	return options[idx]
}

// StepInt moves through options and stops at the ends.
// An unknown current value jumps to the nearest option in the requested direction.
func StepInt(options []int, current, dir int) int {
	if len(options) == 0 || dir == 0 {
		return current
	}
	idx := -1
	for i, opt := range options {
		if opt == current {
			idx = i
			break
		}
	}
	if idx < 0 {
		if dir < 0 {
			best := 0
			for i, opt := range options {
				if opt < current {
					best = i
				}
			}
			return options[best]
		}
		for _, opt := range options {
			if opt > current {
				return opt
			}
		}
		return options[len(options)-1]
	}
	idx += dir
	if idx < 0 {
		return options[0]
	}
	if idx >= len(options) {
		return options[len(options)-1]
	}
	return options[idx]
}

// StepFloat adds dir*step and clamps to [min, max], rounded to one decimal.
func StepFloat(current, step, min, max float64, dir int) float64 {
	if current < min {
		current = min
	}
	if current > max {
		current = max
	}
	next := math.Round((current+float64(dir)*step)*10) / 10
	if next < min {
		return min
	}
	if next > max {
		return max
	}
	return next
}
