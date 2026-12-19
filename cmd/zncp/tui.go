package main

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/jfriend/zncp/ncp"
	"github.com/spf13/cobra"
)

var (
	styleHeader = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	styleStatus = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	styleInput  = lipgloss.NewStyle().Foreground(lipgloss.Color("255"))
	styleHelp   = lipgloss.NewStyle().Foreground(lipgloss.Color("242"))
	styleEvent  = lipgloss.NewStyle().Foreground(lipgloss.Color("252"))
)

type tuiModel struct {
	ctx    context.Context
	cmd    *cobra.Command
	host   *ncp.Host
	header string
	status string
	events []string
	input  string
	width  int
	height int
	err    string
	quit   bool
}

type hostEventMsg ncp.Event
type tickMsg struct{}

func runTUI(ctx context.Context, cmd *cobra.Command, h *ncp.Host, header string, inf ncp.Info) error {
	m := tuiModel{
		ctx:    ctx,
		cmd:    cmd,
		host:   h,
		header: header,
		status: fmt.Sprintf("joined  devices:%d  permit: use permit-join", len(h.Catalog.List())),
		events: []string{fmt.Sprintf("%s  connected", ts())},
	}
	p := tea.NewProgram(m, tea.WithContext(ctx), tea.WithAltScreen())
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-h.Events():
				if !ok {
					return
				}
				p.Send(hostEventMsg(ev))
			}
		}
	}()
	_, err := p.Run()
	return err
}

func (m tuiModel) Init() tea.Cmd { return nil }

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case hostEventMsg:
		m.events = append(m.events, formatEvent(ncp.Event(msg)))
		if len(m.events) > 200 {
			m.events = m.events[len(m.events)-200:]
		}
		m.status = fmt.Sprintf("devices:%d  last:%s", len(m.host.Catalog.List()), ncp.Event(msg).Kind)
		return m, nil
	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyCtrlC, tea.KeyEsc:
			m.quit = true
			return m, tea.Quit
		case tea.KeyEnter:
			line := strings.TrimSpace(m.input)
			m.input = ""
			if line == "" {
				return m, nil
			}
			m.events = append(m.events, ": "+line)
			quit, err := handleREPL(m.ctx, m.cmd, m.host, line)
			if err != nil {
				m.err = err.Error()
				m.events = append(m.events, "error: "+err.Error())
			} else {
				m.err = ""
			}
			if quit {
				m.quit = true
				return m, tea.Quit
			}
			m.status = fmt.Sprintf("devices:%d", len(m.host.Catalog.List()))
			return m, nil
		case tea.KeyBackspace:
			if len(m.input) > 0 {
				m.input = m.input[:len(m.input)-1]
			}
			return m, nil
		case tea.KeyRunes:
			m.input += string(msg.Runes)
			return m, nil
		}
	}
	return m, nil
}

func (m tuiModel) View() string {
	if m.quit {
		return ""
	}
	w := m.width
	if w <= 0 {
		w = 80
	}
	h := m.height
	if h <= 0 {
		h = 24
	}
	var b strings.Builder
	b.WriteString(styleHeader.Render(truncate(m.header, w)))
	b.WriteString("\n")
	b.WriteString(styleStatus.Render(truncate(m.status, w)))
	b.WriteString("\n")
	b.WriteString(strings.Repeat("─", min(w, 80)))
	b.WriteString("\n")

	logLines := h - 6
	if logLines < 3 {
		logLines = 3
	}
	start := 0
	if len(m.events) > logLines {
		start = len(m.events) - logLines
	}
	for _, line := range m.events[start:] {
		b.WriteString(styleEvent.Render(truncate(line, w)))
		b.WriteString("\n")
	}
	b.WriteString(strings.Repeat("─", min(w, 80)))
	b.WriteString("\n")
	b.WriteString(styleInput.Render(": " + m.input + "█"))
	b.WriteString("\n")
	b.WriteString(styleHelp.Render(truncate(helpText(), w)))
	if m.err != "" {
		b.WriteString("\n")
		b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Render(truncate(m.err, w)))
	}
	return b.String()
}

func truncate(s string, w int) string {
	if w <= 0 || len(s) <= w {
		return s
	}
	if w <= 1 {
		return s[:w]
	}
	return s[:w-1] + "…"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
