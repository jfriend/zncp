// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jonathan Friend
//
// zncp — Zigbee NCP host CLI

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/ncp"
	"github.com/spf13/cobra"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print zncp and target EZSP version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(cmd.OutOrStdout(), "zncp %s\nEZSP protocol %d+\n", buildVersion(), ezsp.MinProtocolVersion)
			return nil
		},
	}
}

func newRestoreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restore [file]",
		Short: "Restore NCP state from ncp-backup.json",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			path := ncp.Dir{Path: dataDir}.BackupPath()
			if len(args) == 1 {
				path = args[0]
			}
			snap, err := loadBackupFile(path)
			if err != nil {
				return err
			}
			s, err := openSession(ctx, cmd)
			if err != nil {
				return err
			}
			defer s.Close()
			if err := s.Restore(ctx, snap); err != nil {
				return err
			}
			outPath, err := s.WriteBackup(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "restored PAN 0x%04x ch %d; wrote %s (0600)\n",
				snap.PANID, snap.Channel, outPath)
			return nil
		},
	}
}

func newPermitJoinCmd() *cobra.Command {
	var seconds int
	cmd := &cobra.Command{
		Use:   "permit-join",
		Short: "Open the network for joining",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			if seconds < 0 || seconds > 255 {
				return fmt.Errorf("--seconds must be 0–255")
			}
			h, err := openHost(ctx, cmd)
			if err != nil {
				return err
			}
			defer h.Close()
			if err := requireJoined(ctx, h); err != nil {
				return err
			}
			if err := h.PermitJoin(ctx, byte(seconds)); err != nil {
				return err
			}
			if seconds == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "permit-join off")
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "permit-join %d s\n", seconds)
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&seconds, "seconds", 254, "join window (0 = off, 254 ≈ until disabled)")
	return cmd
}

func newDevicesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "List devices on the PAN / local catalog",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			h, err := openHost(ctx, cmd)
			if err != nil {
				return err
			}
			defer h.Close()
			if err := requireJoined(ctx, h); err != nil {
				return err
			}
			recs := h.Catalog.List()
			children, _ := h.ChildTable(ctx)
			if asJSON {
				type row struct {
					IEEE         string `json:"ieee"`
					NWK          string `json:"nwk,omitempty"`
					FriendlyName string `json:"friendly_name,omitempty"`
					Manufacturer string `json:"manufacturer,omitempty"`
					Model        string `json:"model,omitempty"`
					Source       string `json:"source"`
				}
				seen := map[string]bool{}
				var out []row
				for _, r := range recs {
					out = append(out, row{
						IEEE: r.IEEE, NWK: r.NWK, FriendlyName: r.FriendlyName,
						Manufacturer: r.Manufacturer, Model: r.Model, Source: "catalog",
					})
					seen[r.IEEE] = true
				}
				for _, c := range children {
					key := c.EUI64.Hex()
					if seen[key] {
						continue
					}
					out = append(out, row{
						IEEE: key, NWK: fmt.Sprintf("%04x", c.NWK), Source: "child_table",
					})
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			}
			out := cmd.OutOrStdout()
			if len(recs) == 0 && len(children) == 0 {
				fmt.Fprintln(out, "(no devices in catalog or child table)")
				return nil
			}
			for _, r := range recs {
				fmt.Fprintf(out, "%-23s  nwk=%-6s  %-12s  %s\n",
					r.IEEE, r.NWK, r.DisplayName(), fmt.Sprintf("%s / %s", r.Manufacturer, r.Model))
			}
			seen := map[string]bool{}
			for _, r := range recs {
				seen[r.IEEE] = true
			}
			for _, c := range children {
				key := c.EUI64.Hex()
				if seen[key] {
					continue
				}
				fmt.Fprintf(out, "%-23s  nwk=%04x   (child table, not interviewed)\n", key, c.NWK)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit JSON")
	return cmd
}

func newLeaveCmd() *cobra.Command {
	var forget bool
	cmd := &cobra.Command{
		Use:   "leave [ieee]",
		Short: "Send ZDO Leave to a device",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			ieee, err := ezsp.ParseEUI64(args[0])
			if err != nil {
				return err
			}
			h, err := openHost(ctx, cmd)
			if err != nil {
				return err
			}
			defer h.Close()
			if err := requireJoined(ctx, h); err != nil {
				return err
			}
			if err := h.LeaveDevice(ctx, ieee, forget); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "leave sent to %s\n", ieee)
			return nil
		},
	}
	cmd.Flags().BoolVar(&forget, "forget", true, "also drop from devices.json")
	return cmd
}

func parseSecondsArg(arg string, def byte) (byte, error) {
	if arg == "" {
		return def, nil
	}
	if arg == "off" {
		return 0, nil
	}
	n, err := strconv.Atoi(arg)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("seconds must be 0–255 or off")
	}
	return byte(n), nil
}
