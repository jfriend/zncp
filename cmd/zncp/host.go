package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ncp"
	"github.com/spf13/cobra"
)

func openHost(ctx context.Context, cmd *cobra.Command) (*ncp.Host, error) {
	s, err := openSession(ctx, cmd)
	if err != nil {
		return nil, err
	}
	cat, err := device.Open(dataDir)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	// Pass slog.Default explicitly so the startup summary and other
	// INFO diagnostics land on stderr (journalctl under systemd) (#10).
	h, err := ncp.StartHostWithOptions(ctx, s, cat, converter.DefaultRegistry(), ncp.HostOptions{Logger: slog.Default()})
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return h, nil
}

func requireJoined(ctx context.Context, h *ncp.Host) error {
	inf, err := h.S.Info(ctx)
	if err != nil {
		return err
	}
	if !inf.HasNetwork {
		return fmt.Errorf("NCP has no PAN; run zncp setup --form first")
	}
	return nil
}
