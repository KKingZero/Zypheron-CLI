package views

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/KKingZero/Cobra-AI/zypheron-go/internal/tui/styles"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

const (
	ClaudeModelLabel   = "Claude API"
	GrokModelLabel     = "Grok"
	GeminiModelLabel   = "Gemini"
	ChatGPTModelLabel  = "OpenAI API"
	KimiModelLabel     = "Kimi"
	LocalAIModelLabel  = "local ai"
	DefaultOllamaModel = "llama3.2"
)

// pickerModels is the Tab provider list, in the same order as the ARK selector.
func pickerModels() []string {
	return []string{
		ClaudeModelLabel,
		GrokModelLabel,
		GeminiModelLabel,
		ChatGPTModelLabel,
		KimiModelLabel,
		LocalAIModelLabel,
	}
}

type ModelSelector struct {
	availableModels []string
	selectedIdx     int
	isOpen          bool
	width           int
}

func NewModelSelector(width int) ModelSelector {
	return ModelSelector{
		availableModels: pickerModels(),
		selectedIdx:     0,
		isOpen:          false,
		width:           width,
	}
}

func (m ModelSelector) Init() tea.Cmd {
	return nil
}

func (m ModelSelector) Update(msg tea.Msg) (ModelSelector, tea.Cmd) {
	// Only handle inputs if open/focused? Or global key?
	// The prompt implies we can "arrow down to it".
	// Implementation: In parent model, if Down arrow pressed from Input, verify focus logic.

	switch msg := msg.(type) {
	case tea.KeyMsg:
		if !m.isOpen {
			return m, nil
		}

		switch msg.String() {
		case "tab", "down", "j":
			m.Move(1)
		case "shift+tab", "up", "k":
			m.Move(-1)
		}
	}

	return m, nil
}

func (m ModelSelector) ModelCount() int {
	return len(m.availableModels)
}

// Move shifts the highlighted provider and wraps at the ends of the list.
func (m *ModelSelector) Move(delta int) {
	n := len(m.availableModels)
	if n == 0 || delta == 0 {
		return
	}
	m.selectedIdx = (m.selectedIdx + delta%n + n) % n
}

// RowAt maps a Y coordinate inside the open picker, including its border, to a model index.
// Line 0 is the top rule. Model rows start on the next line.
func (m ModelSelector) RowAt(localY int) (int, bool) {
	if !m.isOpen {
		return 0, false
	}
	idx := localY - 1
	if idx < 0 || idx >= len(m.availableModels) {
		return 0, false
	}
	return idx, true
}

// pickerLabel is the short name drawn in the box. The stored label stays "local ai".
func pickerLabel(model string) string {
	if strings.EqualFold(model, LocalAIModelLabel) {
		return "local"
	}
	return model
}

func (m ModelSelector) View() string {
	if len(m.availableModels) == 0 {
		return styles.MutedStyle.Render("Model: [none]")
	}
	if !m.isOpen {
		return styles.MutedStyle.Render(fmt.Sprintf("Model: [%s ▼]  click or Tab", m.availableModels[m.selectedIdx]))
	}
	return m.renderPicker()
}

// renderPicker draws the ARK provider box: a title rule, one row per provider, and an arrow on the highlight.
func (m ModelSelector) renderPicker() string {
	const inner = 22
	title := " PROVIDER "
	topFill := inner - 1 - len([]rune(title))
	if topFill < 1 {
		topFill = 1
	}
	top := "┌─" + title + strings.Repeat("─", topFill) + "┐"
	bot := "└" + strings.Repeat("─", inner) + "┘"

	var b strings.Builder
	b.WriteString(styles.MutedStyle.Render(top))
	for i, md := range m.availableModels {
		label := pickerLabel(md)
		prefix := "  "
		style := styles.MutedStyle
		if i == m.selectedIdx {
			prefix = "→ "
			style = styles.PromptStyle
		}
		pad := inner - len([]rune(prefix+label))
		if pad < 0 {
			pad = 0
		}
		b.WriteByte('\n')
		b.WriteString(styles.MutedStyle.Render("│"))
		b.WriteString(style.Render(prefix + label + strings.Repeat(" ", pad)))
		b.WriteString(styles.MutedStyle.Render("│"))
	}
	b.WriteByte('\n')
	b.WriteString(styles.MutedStyle.Render(bot))
	return b.String()
}

func (m ModelSelector) Height() int {
	return lipgloss.Height(m.View())
}

// Helper methods for parent
func (m *ModelSelector) Toggle() {
	m.isOpen = !m.isOpen
}

func (m *ModelSelector) SetIndex(i int) {
	m.selectedIdx = i
}

func (m ModelSelector) SelectedIndex() int {
	return m.selectedIdx
}

func (m ModelSelector) SelectedModel() string {
	if len(m.availableModels) == 0 {
		return ""
	}
	return m.availableModels[m.selectedIdx]
}

func (m *ModelSelector) Open() {
	m.isOpen = true
}

func (m *ModelSelector) Close() {
	m.isOpen = false
}

func (m ModelSelector) IsOpen() bool {
	return m.isOpen
}

// SelectedProvider returns the provider name for the AI engine (e.g., "gemini" not "gemini-3-flash")
func (m ModelSelector) SelectedProvider() string {
	model := m.SelectedModel()
	return ModelToProvider(model)
}

// ModelToProvider maps display model names to AI engine provider names.
func ModelToProvider(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}

	switch strings.ToLower(model) {
	case strings.ToLower(ClaudeModelLabel), "claude":
		return "claude"
	case strings.ToLower(GrokModelLabel):
		return "grok"
	case strings.ToLower(GeminiModelLabel):
		return "gemini"
	case strings.ToLower(ChatGPTModelLabel), "chatgpt", "openai":
		return "openai"
	case strings.ToLower(KimiModelLabel):
		return "kimi"
	case strings.ToLower(LocalAIModelLabel), "local":
		return "ollama"
	}

	lower := strings.ToLower(model)
	switch {
	case strings.HasPrefix(lower, "ollama-"):
		return "ollama"
	case strings.HasPrefix(lower, "claude-"):
		return "claude"
	case strings.HasPrefix(lower, "gpt-"):
		return "openai"
	case strings.HasPrefix(lower, "gemini-"):
		return "gemini"
	case strings.HasPrefix(lower, "kimi-"):
		return "kimi"
	case strings.HasPrefix(lower, "grok-"):
		return "grok"
	case strings.HasPrefix(lower, "deepseek-"):
		return "deepseek"
	}

	return model
}

func ModelRequiresAPIKey(model string) bool {
	return ModelToCredentialProvider(model) != ""
}

func ModelToCredentialProvider(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}

	lower := strings.ToLower(model)
	switch {
	case lower == strings.ToLower(LocalAIModelLabel) || lower == "local" || strings.HasPrefix(lower, "ollama-"):
		return ""
	case lower == strings.ToLower(ClaudeModelLabel) || lower == "claude" || strings.HasPrefix(lower, "claude-"):
		return "anthropic"
	case lower == strings.ToLower(ChatGPTModelLabel) || lower == "chatgpt" || lower == "openai" || strings.HasPrefix(lower, "gpt-"):
		return "openai"
	case lower == strings.ToLower(GeminiModelLabel) || strings.HasPrefix(lower, "gemini-"):
		return "google"
	case lower == strings.ToLower(KimiModelLabel) || strings.HasPrefix(lower, "kimi-"):
		return "kimi"
	case lower == strings.ToLower(GrokModelLabel) || strings.HasPrefix(lower, "grok-"):
		return "grok"
	default:
		return ""
	}
}

func CredentialProviderEnvVar(provider string) string {
	switch strings.TrimSpace(strings.ToLower(provider)) {
	case "anthropic":
		return "ANTHROPIC_API_KEY"
	case "openai":
		return "OPENAI_API_KEY"
	case "google":
		return "GOOGLE_API_KEY"
	case "kimi":
		return "KIMI_API_KEY"
	case "deepseek":
		return "DEEPSEEK_API_KEY"
	case "grok":
		return "GROK_API_KEY"
	default:
		return ""
	}
}

func CredentialProviderLabel(provider string) string {
	switch strings.TrimSpace(strings.ToLower(provider)) {
	case "anthropic":
		return "Claude"
	case "openai":
		return "ChatGPT"
	case "google":
		return "Gemini"
	case "kimi":
		return "Kimi"
	case "deepseek":
		return "DeepSeek"
	case "grok":
		return "Grok"
	default:
		return strings.TrimSpace(provider)
	}
}

func FindModelIndex(models []string, target string) int {
	target = strings.TrimSpace(target)
	for i, model := range models {
		if model == target {
			return i
		}
	}
	return -1
}

// ModelIndex is the picker row for a canonical label. Unknown labels return 0.
func ModelIndex(label string) int {
	if idx := FindModelIndex(pickerModels(), label); idx >= 0 {
		return idx
	}
	return 0
}

// IndexForSavedModel maps a stored model name and provider onto a picker row.
// The second result is false when the saved value is not one of the picker providers.
func IndexForSavedModel(modelName, provider string) (int, bool) {
	modelName = strings.TrimSpace(modelName)
	provider = strings.ToLower(strings.TrimSpace(provider))
	if idx := FindModelIndex(pickerModels(), modelName); idx >= 0 {
		return idx, true
	}

	legacy := map[string]string{
		"claude":     ClaudeModelLabel,
		"chatgpt":    ChatGPTModelLabel,
		"openai":     ChatGPTModelLabel,
		"openai api": ChatGPTModelLabel,
		"grok":       GrokModelLabel,
		"gemini":     GeminiModelLabel,
		"kimi":       KimiModelLabel,
		"local":      LocalAIModelLabel,
		"local ai":   LocalAIModelLabel,
	}
	if label, ok := legacy[strings.ToLower(modelName)]; ok {
		return ModelIndex(label), true
	}

	lower := strings.ToLower(modelName)
	switch {
	case strings.HasPrefix(lower, "ollama-") || provider == "ollama":
		return ModelIndex(LocalAIModelLabel), true
	case strings.HasPrefix(lower, "claude-") || provider == "claude" || provider == "anthropic":
		return ModelIndex(ClaudeModelLabel), true
	case strings.HasPrefix(lower, "grok-") || provider == "grok" || provider == "xai":
		return ModelIndex(GrokModelLabel), true
	case strings.HasPrefix(lower, "gemini-") || provider == "gemini" || provider == "google":
		return ModelIndex(GeminiModelLabel), true
	case strings.HasPrefix(lower, "gpt-") || provider == "openai":
		return ModelIndex(ChatGPTModelLabel), true
	case strings.HasPrefix(lower, "kimi-") || provider == "kimi":
		return ModelIndex(KimiModelLabel), true
	}
	return 0, false
}

// ModelToEngineModel maps display model names to engine model overrides.
// For cloud providers we keep empty to use server defaults. For Ollama we pass the exact model.
func ModelToEngineModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	lower := strings.ToLower(model)
	if strings.HasPrefix(lower, "ollama-") {
		return model[len("ollama-"):]
	}
	if lower == strings.ToLower(LocalAIModelLabel) || lower == "local" {
		return ResolvePreferredOllamaModel()
	}
	return ""
}

func ResolvePreferredOllamaModel() string {
	preferred := fallbackOllamaModel()
	client := http.Client{Timeout: 1500 * time.Millisecond}
	models, err := listOllamaModels(normalizeOllamaURL(os.Getenv("OLLAMA_URL")), &client)
	if err != nil {
		return preferred
	}
	return SelectOllamaModel(preferred, models)
}

func listOllamaModels(baseURL string, client *http.Client) ([]string, error) {
	models, err := listNativeOllamaModels(baseURL, client)
	if err == nil && len(models) > 0 {
		return models, nil
	}

	v1Models, v1Err := listOpenAICompatibleOllamaModels(baseURL, client)
	if v1Err == nil {
		return v1Models, nil
	}
	if err != nil {
		return nil, err
	}
	return models, nil
}

func listNativeOllamaModels(baseURL string, client *http.Client) ([]string, error) {
	resp, err := client.Get(strings.TrimRight(baseURL, "/") + "/api/tags")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama /api/tags status %d", resp.StatusCode)
	}
	var payload struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return compactModelNames(func() []string {
		names := make([]string, 0, len(payload.Models))
		for _, model := range payload.Models {
			names = append(names, model.Name)
		}
		return names
	}()), nil
}

func listOpenAICompatibleOllamaModels(baseURL string, client *http.Client) ([]string, error) {
	resp, err := client.Get(strings.TrimRight(baseURL, "/") + "/v1/models")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama /v1/models status %d", resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return compactModelNames(func() []string {
		names := make([]string, 0, len(payload.Data))
		for _, model := range payload.Data {
			names = append(names, model.ID)
		}
		return names
	}()), nil
}

func normalizeOllamaURL(raw string) string {
	url := strings.TrimSpace(raw)
	if url == "" {
		return "http://localhost:11434"
	}
	if !strings.Contains(url, "://") {
		url = "http://" + url
	}
	return strings.TrimRight(url, "/")
}

func SelectOllamaModel(preferred string, available []string) string {
	preferred = strings.TrimSpace(preferred)
	if preferred == "" {
		preferred = DefaultOllamaModel
	}

	models := compactModelNames(available)
	if len(models) == 0 {
		return preferred
	}

	for _, model := range models {
		if model == preferred {
			return model
		}
	}

	preferredBase := ollamaModelBase(preferred)
	for _, model := range models {
		if ollamaModelBase(model) == preferredBase {
			return model
		}
	}

	for _, model := range models {
		if !isEmbeddingOllamaModel(model) {
			return model
		}
	}

	return models[0]
}

func compactModelNames(models []string) []string {
	names := make([]string, 0, len(models))
	for _, model := range models {
		name := strings.TrimSpace(model)
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	return names
}

func ollamaModelBase(model string) string {
	return strings.SplitN(strings.TrimSpace(model), ":", 2)[0]
}

func isEmbeddingOllamaModel(model string) bool {
	lower := strings.ToLower(model)
	return strings.Contains(lower, "embed") || strings.Contains(lower, "embedding")
}

func fallbackOllamaModel() string {
	if model := strings.TrimSpace(os.Getenv("OLLAMA_MODEL")); model != "" {
		return model
	}
	return DefaultOllamaModel
}
