package ncp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const InstallCodesMode = os.FileMode(0o600)

// InstallCodeEntry is one Z3 install-code row (secret).
type InstallCodeEntry struct {
	IEEE        string `json:"ieee"`
	InstallCode string `json:"install_code"`
}

type installCodesDoc struct {
	Codes []InstallCodeEntry `json:"codes"`
}

func (d Dir) InstallCodesPath() string {
	return filepath.Join(d.Path, InstallCodesFile)
}

// ReadInstallCodes loads install-codes.json (empty list if missing).
func (d Dir) ReadInstallCodes() ([]InstallCodeEntry, error) {
	data, err := os.ReadFile(d.InstallCodesPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var doc installCodesDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc.Codes, nil
}

// WriteInstallCodes writes install-codes.json with mode 0600. Never log contents.
func (d Dir) WriteInstallCodes(codes []InstallCodeEntry) error {
	if err := d.Ensure(); err != nil {
		return err
	}
	if codes == nil {
		codes = []InstallCodeEntry{}
	}
	data, err := json.MarshalIndent(installCodesDoc{Codes: codes}, "", "  ")
	if err != nil {
		return err
	}
	path := d.InstallCodesPath()
	if err := os.WriteFile(path, data, InstallCodesMode); err != nil {
		return err
	}
	if err := os.Chmod(path, InstallCodesMode); err != nil {
		return err
	}
	return nil
}

// UpsertInstallCode adds or replaces one entry by IEEE hex.
func (d Dir) UpsertInstallCode(ieee, code string) error {
	if ieee == "" || code == "" {
		return fmt.Errorf("ncp: install code requires ieee and install_code")
	}
	codes, err := d.ReadInstallCodes()
	if err != nil {
		return err
	}
	found := false
	for i, c := range codes {
		if c.IEEE == ieee {
			codes[i].InstallCode = code
			found = true
			break
		}
	}
	if !found {
		codes = append(codes, InstallCodeEntry{IEEE: ieee, InstallCode: code})
	}
	return d.WriteInstallCodes(codes)
}
