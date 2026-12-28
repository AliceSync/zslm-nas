// Package host is the complete host control surface. There is deliberately
// no operation for shell commands, arbitrary paths, unit names or domain XML.
package host

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/AliceSync/go-nas/internal/appliance"
	"github.com/AliceSync/go-nas/internal/market"
)

type API interface {
	Do(context.Context, Request) (Reply, error)
	Install(context.Context, VM, io.Reader) error
	Console(context.Context, string) (net.Conn, error)
}

type Request struct {
	Market  *market.Request    `json:"market,omitempty"`
	System  *appliance.Request `json:"system,omitempty"`
	Op      string             `json:"op"`
	Name    string             `json:"name,omitempty"`
	Action  string             `json:"action,omitempty"`
	Level   string             `json:"level,omitempty"`
	Disks   []string           `json:"disks,omitempty"`
	Token   string             `json:"token,omitempty"`
	Confirm string             `json:"confirm,omitempty"`
	Owner   string             `json:"owner,omitempty"`
}

type Reply struct {
	Market   *market.Reply             `json:"market,omitempty"`
	System   *appliance.Status         `json:"system,omitempty"`
	Disks    []Disk                    `json:"disks,omitempty"`
	Arrays   []Array                   `json:"arrays,omitempty"`
	Volumes  []Volume                  `json:"volumes,omitempty"`
	Members  map[string][]MemberStatus `json:"members,omitempty"`
	Plan     *Plan                     `json:"plan,omitempty"`
	Services []Service                 `json:"services,omitempty"`
	Text     string                    `json:"text,omitempty"`
	VMs      []VM                      `json:"vms,omitempty"`
	Features *Features                 `json:"features,omitempty"`
}

type Disk struct {
	Name     string   `json:"name"`
	Model    string   `json:"model"`
	Size     int64    `json:"size"`
	Sector   int      `json:"sector"`
	Serial   string   `json:"serial"`
	WWN      string   `json:"wwn"`
	Bus      string   `json:"bus"`
	Mounts   []string `json:"mounts,omitempty"`
	FSType   string   `json:"fstype,omitempty"`
	Device   string   `json:"device"`
	Sequence string   `json:"sequence"`
	Blocked  string   `json:"blocked,omitempty"`
}

type Array struct {
	Device   string   `json:"device"`
	UUID     string   `json:"uuid"`
	Level    string   `json:"level"`
	State    string   `json:"state"`
	Degraded int      `json:"degraded"`
	Disks    []string `json:"disks"`
	Sync     string   `json:"sync"`
	Progress string   `json:"progress"`
	Size     int64    `json:"size"`
}

type Volume struct {
	Name          string    `json:"name"`
	Level         string    `json:"level"`
	Disks         []Disk    `json:"disks"`
	Stage         string    `json:"stage"`
	UUID          string    `json:"uuid,omitempty"`
	FSID          string    `json:"fsid,omitempty"`
	Mounted       bool      `json:"mounted"`
	IdentityIssue string    `json:"identityIssue,omitempty"` // reported from the last attach attempt, never persisted
	Created       time.Time `json:"created"`
}

type Plan struct {
	Name     string    `json:"name"`
	Level    string    `json:"level"`
	Disks    []Disk    `json:"disks"`
	Capacity int64     `json:"capacity"`
	Phrase   string    `json:"phrase"`
	Token    string    `json:"token"`
	Expires  time.Time `json:"expires"`
	owner    string
}

type Service struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      string `json:"active"`
	Enabled     string `json:"enabled"`
	Load        string `json:"load"`
}

type VM struct {
	Name    string `json:"name"`
	CPUs    int    `json:"cpus"`
	Memory  int    `json:"memory"` // MiB
	Disk    int    `json:"disk"`   // GiB
	SHA256  string `json:"sha256"`
	Network bool   `json:"network"`
	UUID    string `json:"uuid,omitempty"`
	State   string `json:"state,omitempty"`
	ISO     bool   `json:"iso"`
	ISOSize int64  `json:"isoSize,omitempty"`
	Engine  string `json:"engine,omitempty"`
}
type Features struct {
	RAID    bool `json:"raid"`
	SMART   bool `json:"smart"`
	Libvirt bool `json:"libvirt"`
	KVM     bool `json:"kvm"`
}
