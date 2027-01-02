// Package host is the complete host control surface. There is deliberately
// no operation for shell commands, arbitrary paths, unit names or domain XML.
package host

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/ups"
)

type API interface {
	Do(context.Context, Request) (Reply, error)
	Install(context.Context, VM, io.Reader) error
	Console(context.Context, string) (net.Conn, error)
}

type ExportStatus struct {
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	Warning     string `json:"warning,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}
type Request struct {
	Filesystem  string             `json:"filesystem,omitempty"`
	DisplayName string             `json:"displayName,omitempty"`
	Docker      *docker.Request    `json:"docker,omitempty"`
	SizeMiB     int                `json:"sizeMiB,omitempty"`
	UPS         *ups.Policy        `json:"ups,omitempty"`
	Local       string             `json:"local,omitempty"`
	Link        *LinkConfig        `json:"link,omitempty"`
	Listener    int                `json:"listener,omitempty"`
	Firewall    *FirewallPolicy    `json:"firewall,omitempty"`
	Network     *NetworkSpec       `json:"network,omitempty"`
	Exports     []model.Share      `json:"exports,omitempty"`
	Hardware    *VM                `json:"hardware,omitempty"`
	Slot        int                `json:"slot,omitempty"`
	Revision    uint64             `json:"revision,omitempty"`
	Standby     *StandbyPolicy     `json:"standby,omitempty"`
	Health      *HealthPolicy      `json:"health,omitempty"`
	System      *appliance.Request `json:"system,omitempty"`
	Op          string             `json:"op"`
	Name        string             `json:"name,omitempty"`
	Action      string             `json:"action,omitempty"`
	Level       string             `json:"level,omitempty"`
	Disks       []string           `json:"disks,omitempty"`
	Token       string             `json:"token,omitempty"`
	Confirm     string             `json:"confirm,omitempty"`
	Owner       string             `json:"owner,omitempty"`
}

type Reply struct {
	ToolStorage    *model.ToolStorage        `json:"toolStorage,omitempty"`
	Recovery       *Recovery                 `json:"recovery,omitempty"`
	AppStorage     *AppStorage               `json:"appStorage,omitempty"`
	Docker         *docker.Status            `json:"docker,omitempty"`
	Swap           *SwapStatus               `json:"swap,omitempty"`
	Space          *appliance.SystemSpace    `json:"systemSpace,omitempty"`
	AutoTask       *addon.Status             `json:"autotask,omitempty"`
	UPS            *UPSStatus                `json:"ups,omitempty"`
	Interfaces     *Interfaces               `json:"interfaces,omitempty"`
	Firewall       *FirewallStatus           `json:"firewall,omitempty"`
	VMNets         *VMNetworkList            `json:"vmNets,omitempty"`
	VMNetwork      *VMNetwork                `json:"vmNetwork,omitempty"`
	Export         *ExportStatus             `json:"export,omitempty"`
	Found          []FoundPool               `json:"found,omitempty"`
	SFTP           *SFTPStatus               `json:"sftp,omitempty"`
	Layouts        map[int][]Layout          `json:"layouts,omitempty"`
	Program        *appliance.ProgramStatus  `json:"program,omitempty"`
	ProgramPreview *appliance.ProgramPreview `json:"programPreview,omitempty"`
	FSResult       *FSReport                 `json:"fsResult,omitempty"`
	FSChecks       map[string]FSReport       `json:"fsChecks,omitempty"`
	Maintenance    map[string]Maintenance    `json:"maintenance,omitempty"`
	DiskControls   map[string]DiskControl    `json:"diskControls,omitempty"`
	Health         *HealthReport             `json:"health,omitempty"`
	System         *appliance.Status         `json:"system,omitempty"`
	Disks          []Disk                    `json:"disks,omitempty"`
	Arrays         []Array                   `json:"arrays,omitempty"`
	Volumes        []Volume                  `json:"volumes,omitempty"`
	Members        map[string][]MemberStatus `json:"members,omitempty"`
	Plan           *Plan                     `json:"plan,omitempty"`
	Services       []Service                 `json:"services,omitempty"`
	Text           string                    `json:"text,omitempty"`
	VMs            []VM                      `json:"vms,omitempty"`
	Features       *Features                 `json:"features,omitempty"`
}

type Disk struct {
	DataPartition string `json:"dataPartition,omitempty"`
	Resettable    bool   `json:"resettable,omitempty"`
	reclaimKind   string
	candidate     string   // derived from lsblk in the agent only
	Reusable      bool     `json:"reusable,omitempty"`
	ATA           bool     `json:"ata,omitempty"`
	Rotational    bool     `json:"rotational,omitempty"`
	Name          string   `json:"name"`
	Model         string   `json:"model"`
	Size          int64    `json:"size"`
	Sector        int      `json:"sector"`
	Serial        string   `json:"serial"`
	WWN           string   `json:"wwn"`
	Bus           string   `json:"bus"`
	Mounts        []string `json:"mounts,omitempty"`
	FSType        string   `json:"fstype,omitempty"`
	Device        string   `json:"device"`
	Sequence      string   `json:"sequence"`
	Blocked       string   `json:"blocked,omitempty"`
}

type Array struct {
	Mismatch *uint64  `json:"mismatch,omitempty"`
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
	Replacement   *Replacement `json:"replacement,omitempty"`
	Filesystem    string       `json:"filesystem,omitempty"`
	LabelTag      string       `json:"labelTag,omitempty"` // Only populated in the web inventory.
	DisplayName   string       `json:"displayName,omitempty"`
	Active        bool         `json:"active,omitempty"` // Kernel mount present, even after a write guard revokes publication.
	Protection    string       `json:"protection,omitempty"`
	PoolState     string       `json:"poolState,omitempty"`
	Name          string       `json:"name"`
	Level         string       `json:"level"`
	Disks         []Disk       `json:"disks"`
	Stage         string       `json:"stage"`
	UUID          string       `json:"uuid,omitempty"`
	FSID          string       `json:"fsid,omitempty"`
	Mounted       bool         `json:"mounted"`
	IdentityIssue string       `json:"identityIssue,omitempty"` // reported from the last attach attempt, never persisted
	Created       time.Time    `json:"created"`
}

type Plan struct {
	Filesystem  string    `json:"filesystem,omitempty"`
	DisplayName string    `json:"displayName,omitempty"`
	Name        string    `json:"name"`
	Level       string    `json:"level"`
	Disks       []Disk    `json:"disks"`
	Capacity    int64     `json:"capacity"`
	Phrase      string    `json:"phrase"`
	Token       string    `json:"token"`
	Expires     time.Time `json:"expires"`
	owner       string
}

type Service struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      string `json:"active"`
	Enabled     string `json:"enabled"`
	Load        string `json:"load"`
}

type VMDisk struct {
	Registration string `json:"registration,omitempty"`
	Image        string `json:"image,omitempty"` // relative to this guest's private directory, without extension
	IO           string `json:"io,omitempty"`
	Discard      bool   `json:"discard,omitempty"`
	LimitMiB     int    `json:"limitMiB,omitempty"`
	ReadOnly     bool   `json:"readOnly,omitempty"`
	Slot         int    `json:"slot"`
	Pool         string `json:"pool"`
	FSID         string `json:"fsid,omitempty"`
	Size         int    `json:"size"` // GiB
	Format       string `json:"format"`
	Bus          string `json:"bus"`
	Cache        string `json:"cache"`
	Detached     bool   `json:"detached"`
}
type VM struct {
	Allocation string      `json:"allocation,omitempty"` // Input-only revision for a new disk selection.
	Link       string      `json:"link,omitempty"`
	ExtraNICs  []VMAdapter `json:"extraNICs,omitempty"`
	Forwards   []Forward   `json:"forwards,omitempty"`
	Sockets    int         `json:"sockets,omitempty"`
	Threads    int         `json:"threads,omitempty"`
	Firmware   string      `json:"firmware,omitempty"`
	Boot       string      `json:"boot,omitempty"`
	Clock      string      `json:"clock,omitempty"`
	USB        string      `json:"usb,omitempty"`
	Agent      bool        `json:"agent,omitempty"`
	Serial     bool        `json:"serial,omitempty"`
	Name       string      `json:"name"`
	CPUs       int         `json:"cpus"`
	Memory     int         `json:"memory"` // MiB
	Disks      []VMDisk    `json:"disks"`
	SHA256     string      `json:"sha256"`
	Network    bool        `json:"network"`
	NIC        string      `json:"nic"`
	Video      string      `json:"video"`
	CPUModel   string      `json:"cpuModel"`
	Tablet     bool        `json:"tablet"`
	Balloon    bool        `json:"balloon"`
	RNG        bool        `json:"rng"`
	UUID       string      `json:"uuid,omitempty"`
	Revision   uint64      `json:"revision"`
	State      string      `json:"state,omitempty"`
	ISO        bool        `json:"iso"`
	ISOSize    int64       `json:"isoSize,omitempty"`
	Engine     string      `json:"engine,omitempty"`
}
type Features struct {
	XFS        bool `json:"xfs"`
	Passt      bool `json:"passt"`
	DHCP       bool `json:"dhcp"`
	UEFI       bool `json:"uefi,omitempty"`
	Single     bool `json:"single"`
	ZFS        bool `json:"zfs"`
	ZFSTools   bool `json:"zfsTools"`
	ZFSModule  bool `json:"zfsModule"`
	ZFSBlocked bool `json:"zfsBlocked,omitempty"`
	RAID       bool `json:"raid"`
	SMART      bool `json:"smart"`
	Libvirt    bool `json:"libvirt"`
	KVM        bool `json:"kvm"`
}
