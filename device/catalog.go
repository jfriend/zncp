// Package device stores the local zncp device catalog (devices.json).
package device

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zdo"
)

const (
	FileName = "devices.json"
	FileMode = os.FileMode(0o644)
)

// Endpoint is a cached simple descriptor.
type Endpoint struct {
	ID          byte     `json:"id"`
	ProfileID   uint16   `json:"profile_id"`
	DeviceID    uint16   `json:"device_id"`
	InClusters  []uint16 `json:"in_clusters"`
	OutClusters []uint16 `json:"out_clusters"`
}

// Record is one interviewed device in the local catalog.
type Record struct {
	IEEE         string `json:"ieee"`
	NWK          string `json:"nwk,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	// LogicalType is the ZDO Node Descriptor logical type:
	// "coordinator", "router", "end_device", or "" when unknown (#19).
	LogicalType   string     `json:"logical_type,omitempty"`
	InterviewedAt string     `json:"interviewed_at,omitempty"`
	Endpoints     []Endpoint `json:"endpoints,omitempty"`
	LastSeenAt    string     `json:"last_seen_at,omitempty"`
}

type fileDoc struct {
	Devices []Record `json:"devices"`
}

// Catalog is a thread-safe devices.json store.
type Catalog struct {
	mu   sync.Mutex
	path string
	doc  fileDoc
}

func Open(dataDir string) (*Catalog, error) {
	c := &Catalog{path: filepath.Join(dataDir, FileName)}
	data, err := os.ReadFile(c.path)
	if err != nil {
		if os.IsNotExist(err) {
			c.doc.Devices = []Record{}
			return c, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, &c.doc); err != nil {
		return nil, err
	}
	if c.doc.Devices == nil {
		c.doc.Devices = []Record{}
	}
	return c, nil
}

func (c *Catalog) Path() string { return c.path }

func (c *Catalog) List() []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Record, len(c.doc.Devices))
	copy(out, c.doc.Devices)
	return out
}

func (c *Catalog) Get(ieee ezsp.EUI64) (Record, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ieee.Hex()
	for _, d := range c.doc.Devices {
		if normalizeIEEE(d.IEEE) == key {
			return d, true
		}
	}
	return Record{}, false
}

func (c *Catalog) Upsert(r Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r.IEEE = normalizeIEEE(r.IEEE)
	for i, d := range c.doc.Devices {
		if normalizeIEEE(d.IEEE) == r.IEEE {
			c.doc.Devices[i] = r
			return c.saveLocked()
		}
	}
	c.doc.Devices = append(c.doc.Devices, r)
	return c.saveLocked()
}

func (c *Catalog) Remove(ieee ezsp.EUI64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ieee.Hex()
	out := c.doc.Devices[:0]
	for _, d := range c.doc.Devices {
		if normalizeIEEE(d.IEEE) != key {
			out = append(out, d)
		}
	}
	c.doc.Devices = out
	return c.saveLocked()
}

func (c *Catalog) saveLocked() error {
	data, err := json.MarshalIndent(c.doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(c.path, data, FileMode); err != nil {
		return err
	}
	return os.Chmod(c.path, FileMode)
}

func normalizeIEEE(s string) string {
	e, err := ezsp.ParseEUI64(s)
	if err != nil {
		return s
	}
	return e.Hex()
}

func FromInterview(ieee ezsp.EUI64, nwk uint16, mfr, model string, sds []zdo.SimpleDescriptor) Record {
	eps := make([]Endpoint, 0, len(sds))
	for _, sd := range sds {
		eps = append(eps, Endpoint{
			ID: sd.Endpoint, ProfileID: sd.ProfileID, DeviceID: sd.DeviceID,
			InClusters:  append([]uint16(nil), sd.InClusters...),
			OutClusters: append([]uint16(nil), sd.OutClusters...),
		})
	}
	return Record{
		IEEE:          ieee.Hex(),
		NWK:           fmt.Sprintf("%04x", nwk),
		Manufacturer:  mfr,
		Model:         model,
		InterviewedAt: time.Now().UTC().Format(time.RFC3339),
		LastSeenAt:    time.Now().UTC().Format(time.RFC3339),
		Endpoints:     eps,
	}
}

func (r Record) EUI64() (ezsp.EUI64, error) {
	return ezsp.ParseEUI64(r.IEEE)
}

func (r Record) NWKAddr() (uint16, error) {
	if r.NWK == "" {
		return 0, fmt.Errorf("device: missing nwk")
	}
	var n uint16
	_, err := fmt.Sscanf(r.NWK, "%x", &n)
	return n, err
}

func (r Record) DisplayName() string {
	if r.FriendlyName != "" {
		return r.FriendlyName
	}
	if r.Model != "" {
		return r.Model
	}
	return r.IEEE
}
