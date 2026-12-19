package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/ncp"
	"github.com/spf13/cobra"
)

func newSetupCmd() *cobra.Command {
	var (
		form         bool
		takeOver     bool
		factoryReset bool
		yes          bool
		channel      int
		adopt        string
	)
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Guided first-time coordinator and network setup",
		Long: `Connect to the NCP, detect blank vs existing network, form or adopt a PAN,
and write coordinator.json plus ncp-backup.json under --data-dir.

Non-interactive flags (for tests and scripting):
  --form              form a new network
  --channel N         11–26 (0 = auto, currently channel 25)
  --adopt PATH        restore from an open-coordinator-backup JSON file
  --take-over         keep the NCP's existing PAN and export backup
  --factory-reset     wipe the existing PAN (requires --yes)
  --yes               do not prompt`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSetup(cmd, setupFlags{
				form: form, takeOver: takeOver, factoryReset: factoryReset,
				yes: yes, channel: channel, adopt: adopt,
			})
		},
	}
	cmd.Flags().BoolVar(&form, "form", false, "form a new network")
	cmd.Flags().IntVar(&channel, "channel", 0, "form channel 11–26 (0 = auto)")
	cmd.Flags().StringVar(&adopt, "adopt", "", "path to open-coordinator-backup JSON to restore")
	cmd.Flags().BoolVar(&takeOver, "take-over", false, "export the existing NCP PAN into the data-dir")
	cmd.Flags().BoolVar(&factoryReset, "factory-reset", false, "erase the existing NCP PAN")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not prompt")
	return cmd
}

type setupFlags struct {
	form, takeOver, factoryReset, yes bool
	channel                           int
	adopt                             string
}

func runSetup(cmd *cobra.Command, f setupFlags) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	h := host
	p := port
	in := cmd.InOrStdin()
	out := cmd.OutOrStdout()

	if h == "" && !f.yes {
		h = promptDefault(in, out, "Coordinator TCP host", "")
	}
	if h == "" {
		return fmt.Errorf("host is required")
	}
	if p == 0 {
		p = 7638
	}

	fmt.Fprintf(out, "Connecting to %s:%d…\n", h, p)
	s, err := ncp.Dial(ctx, h, p, ncpOptions())
	if err != nil {
		return err
	}
	defer s.Close()
	s.Host, s.Port = h, p

	if _, err := s.ResumeNetwork(ctx); err != nil {
		return err
	}
	inf, err := s.Info(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "ASH up, %s\n", inf.Version)
	fmt.Fprintf(out, "NCP EUI64: %s\n", inf.EUI64)
	fmt.Fprintf(out, "Network state: %s\n", ezsp.NetworkStatusName(inf.NetworkStatus))
	if inf.HasNetwork {
		fmt.Fprintf(out, "  PAN 0x%04x  EPID %s  ch %d\n",
			inf.Parameters.PANID, inf.Parameters.ExtendedPANID.Hex(), inf.Parameters.RadioChannel)
	}

	action, err := chooseSetupAction(cmd, inf, f)
	if err != nil {
		return err
	}
	switch action {
	case "form":
		ch := byte(f.channel)
		if ch == 0 {
			ch = ezsp.DefaultChannel
		}
		if !f.yes && f.channel == 0 && isInteractive(in) {
			raw := promptDefault(in, out, "Channel [11–26 or auto]", "auto")
			if raw != "" && raw != "auto" {
				n, err := strconv.Atoi(raw)
				if err != nil {
					return fmt.Errorf("channel: %w", err)
				}
				ch = byte(n)
			}
		}
		if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: ch}); err != nil {
			return err
		}
		fmt.Fprintln(out, "Network formed.")
	case "adopt":
		path := f.adopt
		if path == "" && !f.yes {
			path = promptDefault(in, out, "Path to backup JSON", "")
		}
		if path == "" {
			return fmt.Errorf("--adopt PATH is required")
		}
		snap, err := loadBackupFile(path)
		if err != nil {
			return err
		}
		if err := s.Restore(ctx, snap); err != nil {
			return err
		}
		fmt.Fprintln(out, "Network restored from backup.")
	case "take-over":
		fmt.Fprintln(out, "Taking over existing PAN.")
	case "reset-form":
		if !f.yes && !confirm(in, out, "Factory-reset the NCP and form a new network? This cannot be undone") {
			return fmt.Errorf("cancelled")
		}
		if err := s.FactoryReset(ctx); err != nil {
			return err
		}
		ch := byte(f.channel)
		if ch == 0 {
			ch = ezsp.DefaultChannel
		}
		if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: ch}); err != nil {
			return err
		}
		fmt.Fprintln(out, "NCP reset and new network formed.")
	default:
		return fmt.Errorf("cancelled")
	}

	if err := s.Dir.Ensure(); err != nil {
		return err
	}
	path, err := s.WriteBackup(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s (0600) and %s\n", path, s.Dir.CoordinatorPath())
	return nil
}

func chooseSetupAction(cmd *cobra.Command, inf ncp.Info, f setupFlags) (string, error) {
	nflags := 0
	for _, v := range []bool{f.form, f.takeOver, f.factoryReset, f.adopt != ""} {
		if v {
			nflags++
		}
	}
	if nflags > 1 {
		return "", fmt.Errorf("specify only one of --form, --adopt, --take-over, --factory-reset")
	}
	if inf.HasNetwork {
		if f.takeOver {
			return "take-over", nil
		}
		if f.factoryReset {
			return "reset-form", nil
		}
		if f.form {
			return "reset-form", nil
		}
		if f.adopt != "" {
			return "adopt", nil
		}
		if f.yes {
			return "take-over", nil
		}
		if !isInteractive(cmd.InOrStdin()) {
			return "", fmt.Errorf("NCP already has a PAN; pass --take-over or --factory-reset --yes")
		}
		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "Existing network on NCP.")
		fmt.Fprintln(out, "  1) Take over (export backup to data-dir)")
		fmt.Fprintln(out, "  2) Factory reset and form a new network")
		fmt.Fprintln(out, "  3) Cancel")
		switch strings.TrimSpace(readLine(cmd.InOrStdin())) {
		case "1":
			return "take-over", nil
		case "2":
			return "reset-form", nil
		default:
			return "cancel", nil
		}
	}
	if f.takeOver {
		return "", fmt.Errorf("NCP has no PAN to take over")
	}
	if f.adopt != "" {
		return "adopt", nil
	}
	if f.form || f.factoryReset || f.yes {
		return "form", nil
	}
	if !isInteractive(cmd.InOrStdin()) {
		return "", fmt.Errorf("NCP is blank; pass --form or --adopt PATH")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "  1) Form a new network")
	fmt.Fprintln(out, "  2) Adopt existing network from backup file")
	fmt.Fprintln(out, "  3) Cancel")
	switch strings.TrimSpace(readLine(cmd.InOrStdin())) {
	case "1":
		return "form", nil
	case "2":
		return "adopt", nil
	default:
		return "cancel", nil
	}
}

func isInteractive(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func promptDefault(in io.Reader, out io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	s := strings.TrimSpace(readLine(in))
	if s == "" {
		return def
	}
	return s
}

func confirm(in io.Reader, out io.Writer, q string) bool {
	fmt.Fprintf(out, "%s [y/N]: ", q)
	s := strings.ToLower(strings.TrimSpace(readLine(in)))
	return s == "y" || s == "yes"
}

func readLine(in io.Reader) string {
	sc := bufio.NewScanner(in)
	if !sc.Scan() {
		return ""
	}
	return sc.Text()
}
