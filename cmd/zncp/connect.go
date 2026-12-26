package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jfriend/zncp/ash"
	"github.com/jfriend/zncp/backup"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/ncp"
	"github.com/spf13/cobra"
)

func ncpOptions() ncp.Options {
	return ncp.Options{
		Ezsp: ezsp.Options{
			Ash: ash.Options{
				RSTAttempts:   5,
				RSTACKTimeout: 5 * time.Second,
			},
			CommandTimeout: 8 * time.Second,
		},
		DataDir: dataDir,
		Source:  "zncp@" + buildVersion(),
		// ConfigureStack runs inside Dial (before a Host exists), so
		// hand it the default logger explicitly (#12).
		Logger: slog.Default(),
	}
}

func resolveAddr(cmd *cobra.Command) (string, int, error) {
	h := host
	p := port
	d := ncp.Dir{Path: dataDir}
	if c, err := d.ReadCoordinator(); err == nil {
		if h == "" {
			h = c.Host
		}
		if !cmd.Flags().Changed("port") && c.Port != 0 {
			p = c.Port
		}
	}
	if h == "" {
		return "", 0, fmt.Errorf("host is required (pass --host or run zncp setup)")
	}
	if p == 0 {
		p = 7638
	}
	return h, p, nil
}

func openSession(ctx context.Context, cmd *cobra.Command) (*ncp.Session, error) {
	h, p, err := resolveAddr(cmd)
	if err != nil {
		return nil, err
	}
	s, err := ncp.Dial(ctx, h, p, ncpOptions())
	if err != nil {
		return nil, err
	}
	if _, err := s.ResumeNetwork(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func printInfo(cmd *cobra.Command, inf ncp.Info, h string, p int) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "NCP:     %s:%d\n", h, p)
	fmt.Fprintf(out, "EUI64:   %s\n", inf.EUI64)
	fmt.Fprintf(out, "EZSP:    %s\n", inf.Version)
	fmt.Fprintf(out, "Network: %s\n", ezsp.NetworkStatusName(inf.NetworkStatus))
	if inf.HasNetwork {
		fmt.Fprintf(out, "Role:    %s\n", ezsp.NodeTypeName(inf.NodeType))
		fmt.Fprintf(out, "PAN ID:  0x%04x\n", inf.Parameters.PANID)
		fmt.Fprintf(out, "EPID:    %s\n", inf.Parameters.ExtendedPANID.Hex())
		fmt.Fprintf(out, "Channel: %d\n", inf.Parameters.RadioChannel)
	}
}

func loadBackupFile(path string) (backup.Snapshot, error) {
	b, err := backup.ReadFile(path)
	if err != nil {
		return backup.Snapshot{}, err
	}
	return b.Snapshot()
}
