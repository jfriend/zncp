package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
	"github.com/spf13/cobra"
)

func newRunCmd() *cobra.Command {
	var noUI bool
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Stay connected; receive device reports and open the interactive shell",
		Long: `Long-running mode required for sleepy end devices and live attribute reports.

Use --no-ui for line-mode (scripts, CI). On a TTY without --no-ui, a Bubble Tea
status panel is used; both modes share the same command set.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLoop(cmd, noUI)
		},
	}
	cmd.Flags().BoolVar(&noUI, "no-ui", false, "line-mode REPL (no TUI)")
	return cmd
}

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Show coordinator and network summary",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			s, err := openSession(ctx, cmd)
			if err != nil {
				return err
			}
			defer s.Close()
			inf, err := s.Info(ctx)
			if err != nil {
				return err
			}
			h, p, _ := resolveAddr(cmd)
			printInfo(cmd, inf, h, p)
			return nil
		},
	}
}

func newBackupCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "backup",
		Short: "Export NCP state to ncp-backup.json",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			s, err := openSession(ctx, cmd)
			if err != nil {
				return err
			}
			defer s.Close()
			path, err := s.WriteBackup(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (0600)\n", path)
			return nil
		},
	}
}

func runLoop(cmd *cobra.Command, noUI bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	h, err := openHost(ctx, cmd)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := requireJoined(ctx, h); err != nil {
		return err
	}

	inf, err := h.S.Info(ctx)
	if err != nil {
		return err
	}
	hostAddr, portNum, _ := resolveAddr(cmd)
	out := cmd.OutOrStdout()
	header := fmt.Sprintf("zncp — %s:%d — PAN 0x%04x — ch %d — EZSP v%d",
		hostAddr, portNum, inf.Parameters.PANID, inf.Parameters.RadioChannel, inf.Version.Protocol)

	if !noUI && isInteractiveTTY() {
		return runTUI(ctx, cmd, h, header, inf)
	}

	fmt.Fprintln(out, header)
	fmt.Fprintf(out, "%s  connected\n", ts())
	fmt.Fprintln(out, helpText())

	locked := &syncWriter{w: out}
	cmd.SetOut(locked)
	go printHostEvents(ctx, h, locked)

	in := bufio.NewScanner(cmd.InOrStdin())
	for {
		fmt.Fprint(locked, ": ")
		if !in.Scan() {
			return in.Err()
		}
		line := strings.TrimSpace(in.Text())
		line = strings.TrimPrefix(line, ":")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil
		}
		if quit, err := handleREPL(ctx, cmd, h, line); quit {
			fmt.Fprintln(locked, "bye")
			return err
		} else if err != nil {
			fmt.Fprintln(locked, err)
		}
	}
}

func helpText() string {
	return "help: info | permit-join [s] | devices | interview <ieee> | on/off/toggle <ieee> | level <ieee> <0-254> | read <ieee> <cluster> <attr> | leave <ieee> | forget <ieee> | name <ieee> <name> | backup | quit"
}

func handleREPL(ctx context.Context, cmd *cobra.Command, h *ncp.Host, line string) (quit bool, err error) {
	out := cmd.OutOrStdout()
	name, arg := split1(line)
	switch name {
	case "quit", "exit", "q":
		return true, nil
	case "help", "?":
		fmt.Fprintln(out, helpText())
		return false, nil
	case "info":
		inf, err := h.S.Info(ctx)
		if err != nil {
			return false, err
		}
		hostAddr, portNum, _ := resolveAddr(cmd)
		printInfo(cmd, inf, hostAddr, portNum)
		fmt.Fprintf(out, "Devices: %d (catalog)\n", len(h.Catalog.List()))
		return false, nil
	case "backup":
		path, err := h.S.WriteBackup(ctx)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(out, "wrote %s (0600)\n", path)
		return false, nil
	case "permit-join", "join":
		sec, err := parseSecondsArg(arg, 254)
		if err != nil {
			return false, err
		}
		if err := h.PermitJoin(ctx, sec); err != nil {
			return false, err
		}
		if sec == 0 {
			fmt.Fprintln(out, "permit-join off")
		} else {
			fmt.Fprintf(out, "permit-join %d s\n", sec)
		}
		return false, nil
	case "devices":
		for _, r := range h.Catalog.List() {
			fmt.Fprintf(out, "%s  nwk=%s  %s  %s/%s\n", r.IEEE, r.NWK, r.DisplayName(), r.Manufacturer, r.Model)
		}
		children, _ := h.ChildTable(ctx)
		seen := map[string]bool{}
		for _, r := range h.Catalog.List() {
			seen[r.IEEE] = true
		}
		for _, c := range children {
			key := c.EUI64.Hex()
			if seen[key] {
				continue
			}
			fmt.Fprintf(out, "%s  nwk=%04x  (child table)\n", key, c.NWK)
		}
		return false, nil
	case "interview":
		ieee, err := ezsp.ParseEUI64(arg)
		if err != nil {
			return false, err
		}
		rec, err := h.Interview(ctx, ieee)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(out, "interviewed %s %s/%s\n", rec.IEEE, rec.Manufacturer, rec.Model)
		return false, nil
	case "on":
		return false, deviceOnOff(ctx, h, arg, zcl.CmdOn)
	case "off":
		return false, deviceOnOff(ctx, h, arg, zcl.CmdOff)
	case "toggle":
		return false, deviceOnOff(ctx, h, arg, zcl.CmdToggle)
	case "level":
		ieeeStr, rest := split1(arg)
		ieee, err := ezsp.ParseEUI64(ieeeStr)
		if err != nil {
			return false, err
		}
		n, err := strconv.Atoi(rest)
		if err != nil || n < 0 || n > 254 {
			return false, fmt.Errorf("level must be 0–254")
		}
		if err := h.SetLevel(ctx, ieee, byte(n)); err != nil {
			return false, err
		}
		fmt.Fprintf(out, "level %s -> %d\n", ieee, n)
		return false, nil
	case "read":
		return false, replRead(ctx, cmd, h, arg)
	case "leave":
		ieee, err := ezsp.ParseEUI64(arg)
		if err != nil {
			return false, err
		}
		if err := h.LeaveDevice(ctx, ieee, true); err != nil {
			return false, err
		}
		fmt.Fprintf(out, "leave %s\n", ieee)
		return false, nil
	case "forget":
		ieee, err := ezsp.ParseEUI64(arg)
		if err != nil {
			return false, err
		}
		if err := h.ForgetDevice(ieee); err != nil {
			return false, err
		}
		fmt.Fprintf(out, "forgot %s\n", ieee)
		return false, nil
	case "name", "rename":
		ieeeStr, name := split1(arg)
		ieee, err := ezsp.ParseEUI64(ieeeStr)
		if err != nil {
			return false, err
		}
		if name == "" {
			return false, fmt.Errorf("usage: name <ieee> <friendly name>")
		}
		if err := h.SetFriendlyName(ieee, name); err != nil {
			return false, err
		}
		fmt.Fprintf(out, "named %s %q\n", ieee, name)
		return false, nil
	case "add":
		fmt.Fprintln(out, "add wizard: permit-join 120, put device in pairing mode, then interview <ieee> and name <ieee> <label>")
		if err := h.PermitJoin(ctx, 120); err != nil {
			return false, err
		}
		fmt.Fprintln(out, "permit-join 120 s")
		return false, nil
	default:
		return false, fmt.Errorf("%q unknown — %s", name, helpText())
	}
}

func deviceOnOff(ctx context.Context, h *ncp.Host, arg string, cmd byte) error {
	ieee, err := ezsp.ParseEUI64(arg)
	if err != nil {
		return err
	}
	if err := h.OnOff(ctx, ieee, cmd); err != nil {
		return err
	}
	return nil
}

func replRead(ctx context.Context, cmd *cobra.Command, h *ncp.Host, arg string) error {
	parts := strings.Fields(arg)
	if len(parts) < 3 {
		return fmt.Errorf("usage: read <ieee> <cluster_hex> <attr_hex>")
	}
	ieee, err := ezsp.ParseEUI64(parts[0])
	if err != nil {
		return err
	}
	cluster, err := strconv.ParseUint(strings.TrimPrefix(parts[1], "0x"), 16, 16)
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	attr, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "0x"), 16, 16)
	if err != nil {
		return fmt.Errorf("attr: %w", err)
	}
	ep := byte(1)
	if len(parts) >= 4 {
		n, err := strconv.Atoi(parts[3])
		if err != nil {
			return err
		}
		ep = byte(n)
	}
	reps, err := h.ReadAttrs(ctx, ieee, ep, uint16(cluster), uint16(attr))
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	for _, r := range reps {
		if s, ok := r.String(); ok {
			fmt.Fprintf(out, "0x%04x = %q\n", r.ID, s)
		} else if v, ok := r.Uint(); ok {
			fmt.Fprintf(out, "0x%04x = %d\n", r.ID, v)
		} else if v, ok := r.Int(); ok {
			fmt.Fprintf(out, "0x%04x = %d\n", r.ID, v)
		} else {
			fmt.Fprintf(out, "0x%04x type=0x%02x %x\n", r.ID, r.Type, r.Data)
		}
	}
	return nil
}

func printHostEvents(ctx context.Context, h *ncp.Host, out io.Writer) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-h.Events():
			if !ok {
				return
			}
			fmt.Fprintln(out, formatEvent(ev))
		}
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func formatEvent(ev ncp.Event) string {
	base := fmt.Sprintf("%s  %-8s", ev.Time.Format("15:04:05"), ev.Kind)
	if !ev.IEEE.IsZero() {
		base += "  " + ev.IEEE.Hex()
	}
	if ev.NWK != 0 {
		base += fmt.Sprintf("  nwk=%04x", ev.NWK)
	}
	if ev.Message != "" {
		base += "  " + ev.Message
	}
	for _, a := range ev.Attrs {
		if a.Unit != "" {
			base += fmt.Sprintf("  %s=%v%s", a.Key, a.Value, a.Unit)
		} else {
			base += fmt.Sprintf("  %s=%v", a.Key, a.Value)
		}
	}
	return base
}

func ts() string {
	return time.Now().Format("15:04:05")
}

func split1(s string) (string, string) {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimSpace(s[i+1:])
}

func isInteractiveTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
