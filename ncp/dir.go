package ncp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	DirMode          = os.FileMode(0o700)
	CoordinatorFile  = "coordinator.json"
	CoordinatorMode  = os.FileMode(0o644)
	InstallCodesFile = "install-codes.json"
)

// Dir is a zncp data-dir (~/.config/zncp by default).
type Dir struct {
	Path string
}

func (d Dir) Ensure() error {
	if d.Path == "" {
		return fmt.Errorf("ncp: empty data-dir")
	}
	if err := os.MkdirAll(d.Path, DirMode); err != nil {
		return err
	}
	return os.Chmod(d.Path, DirMode)
}

func (d Dir) CoordinatorPath() string {
	return filepath.Join(d.Path, CoordinatorFile)
}

func (d Dir) BackupPath() string {
	return filepath.Join(d.Path, "ncp-backup.json")
}

func (d Dir) HasCoordinator() bool {
	_, err := os.Stat(d.CoordinatorPath())
	return err == nil
}

// Coordinator is the non-secret sidecar written next to ncp-backup.json.
type Coordinator struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	EUI64         string `json:"eui64"`
	Channel       uint8  `json:"channel,omitempty"`
	PANID         string `json:"pan_id,omitempty"`
	ExtendedPANID string `json:"extended_pan_id,omitempty"`
	EZSPProtocol  uint8  `json:"ezsp_protocol,omitempty"`
	BackedUpAt    string `json:"backed_up_at,omitempty"`
}

func (d Dir) WriteCoordinator(c Coordinator) error {
	if err := d.Ensure(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	path := d.CoordinatorPath()
	if err := os.WriteFile(path, data, CoordinatorMode); err != nil {
		return err
	}
	return os.Chmod(path, CoordinatorMode)
}

func (d Dir) ReadCoordinator() (Coordinator, error) {
	data, err := os.ReadFile(d.CoordinatorPath())
	if err != nil {
		return Coordinator{}, err
	}
	var c Coordinator
	if err := json.Unmarshal(data, &c); err != nil {
		return Coordinator{}, err
	}
	return c, nil
}

func Timestamp() string {
	return time.Now().UTC().Format(time.RFC3339)
}
