package components

import (
	"fmt"
	"strings"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/styles"
	"github.com/charmbracelet/lipgloss"
)

type Header struct {
	ActiveTab string
	Width     int
}

func NewHeader() Header {
	return Header{
		ActiveTab: "scan",
	}
}

func (h Header) Update(activeTab string) Header {
	h.ActiveTab = activeTab
	return h
}

type headerTab struct {
	key   string
	label string
	id    string
}

func headerTabs() []headerTab {
	// Tab order follows the pentest flow: recon, scan, AI, tools, history.
	return []headerTab{
		{"R", "Recon", "recon"},
		{"S", "Scan", "scan"},
		{"A", "AI", "ai"},
		{"T", "Tools", "tools"},
		{"H", "History", "history"},
	}
}

func (h Header) tabActive(tab headerTab) bool {
	if strings.EqualFold(h.ActiveTab, tab.id) {
		return true
	}
	return len(h.ActiveTab) > 0 && strings.EqualFold(string(h.ActiveTab[0]), tab.key)
}

func (h Header) renderTab(tab headerTab) string {
	if h.tabActive(tab) {
		return styles.ActiveTabStyle.Render(fmt.Sprintf("[%s]%s", tab.key, tab.label[1:]))
	}
	keyPart := styles.KeyStyle.Render("[" + tab.key + "]")
	labelPart := styles.InactiveTabStyle.Render(tab.label[1:])
	return keyPart + labelPart
}

// TabAt reports which header tab covers terminal column x.
func (h Header) TabAt(x int) (string, bool) {
	if x < 0 {
		return "", false
	}
	pos := 0
	tabs := headerTabs()
	for i, tab := range tabs {
		width := lipgloss.Width(h.renderTab(tab))
		if x < pos+width {
			return tab.id, true
		}
		pos += width
		if i < len(tabs)-1 {
			if x < pos+1 {
				return "", false
			}
			pos++
		}
	}
	return "", false
}

// TabOrigin is the column where tabID starts.
func (h Header) TabOrigin(tabID string) (int, bool) {
	pos := 0
	tabs := headerTabs()
	for i, tab := range tabs {
		if tab.id == tabID {
			return pos, true
		}
		pos += lipgloss.Width(h.renderTab(tab))
		if i < len(tabs)-1 {
			pos++
		}
	}
	return 0, false
}

func (h Header) View() string {
	tabs := headerTabs()
	renderedTabs := make([]string, 0, len(tabs))
	for _, tab := range tabs {
		renderedTabs = append(renderedTabs, h.renderTab(tab))
	}

	leftSide := strings.Join(renderedTabs, " ")
	breadcrumb := styles.Accent("Zypheron") + styles.MutedStyle.Render(" > "+strings.Title(h.ActiveTab))

	return lipgloss.JoinHorizontal(lipgloss.Center,
		leftSide,
		"   ",
		breadcrumb,
	)
}
