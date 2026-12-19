// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jonathan Friend
//
// zncp — Zigbee NCP host CLI

package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var (
	dataDir string
	host    string
	port    int
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "zncp",
		Short: "Host tools for Silicon Labs EZSP network co-processors",
		Long: `zncp is a Go library and CLI for talking to Zigbee coordinators over
ASH-framed EZSP (for example an SLZB-MR5U at tcp://host:7638).

Use "zncp setup" for first-time guided configuration, then "zncp run" to stay
connected and receive attribute reports from joined devices.

This project is not certified by the Connectivity Standards Alliance and does
not claim Zigbee compliance.`,
		SilenceUsage: true,
	}

	root.PersistentFlags().StringVar(&dataDir, "data-dir", defaultDataDir(), "state directory (0700)")
	root.PersistentFlags().StringVar(&host, "host", "", "coordinator host (overrides coordinator.json)")
	root.PersistentFlags().IntVar(&port, "port", 7638, "coordinator TCP port")

	root.AddCommand(
		newVersionCmd(),
		newSetupCmd(),
		newRunCmd(),
		newInfoCmd(),
		newBackupCmd(),
		newRestoreCmd(),
		newPermitJoinCmd(),
		newDevicesCmd(),
		newLeaveCmd(),
	)

	return root
}

func defaultDataDir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return dir + "/zncp"
	}
	return "./zncp-state"
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return s.Value[:7]
			}
		}
	}
	return "dev"
}

func notImplemented(cmd *cobra.Command, _ []string) error {
	return fmt.Errorf("%q is not implemented yet — see docs/design/cli.md", cmd.CommandPath())
}
