package spocontroller

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/k8sstormcenter/sbob-go/conventions"
	"github.com/k8sstormcenter/sbob-go/match"
	sbob "github.com/k8sstormcenter/sbob-go/profile"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	spoMaxSlugLen      = 21
	spoMaxLabelLen     = 63
	spoMaxSubdomainLen = 253
	spoSHA256HexLen    = 64
	spoShortHashLen    = 8
	spoGeneratorValue  = "bobctl"
	dynWildcard        = "⋯"

	annNotExpressedCount           = "sbob/not-expressed-count"
	annSubtractUnexpressedCount    = "sbob/subtract-unexpressed-count"
	annSubtractOverlappingAllowCnt = "sbob/subtract-overlapping-allow-count"
	annEnforceOverlapWarnings      = "sbob/enforce-overlap-warnings"
	annEnforceDifferencesSummary   = "sbob/enforce-differences-summary"
)

var (
	spoStrictPathRe = regexp.MustCompile(`^/(?:[a-zA-Z0-9_./*?+@ -]|@\{[a-zA-Z0-9_]+\})*$`)
	writeFlags      = map[string]bool{
		"O_WRONLY": true, "O_RDWR": true, "O_CREAT": true, "O_APPEND": true, "O_TRUNC": true,
		"write": true,
	}
	spoValidCapabilities = map[string]bool{
		"chown": true, "dac_override": true, "dac_read_search": true,
		"fowner": true, "fsetid": true, "kill": true, "setgid": true,
		"setuid": true, "setpcap": true, "linux_immutable": true,
		"net_bind_service": true, "net_broadcast": true, "net_admin": true,
		"net_raw": true, "ipc_lock": true, "ipc_owner": true,
		"sys_module": true, "sys_rawio": true, "sys_chroot": true,
		"sys_ptrace": true, "sys_pacct": true, "sys_admin": true,
		"sys_boot": true, "sys_nice": true, "sys_resource": true,
		"sys_time": true, "sys_tty_config": true, "mknod": true,
		"lease": true, "audit_write": true, "audit_control": true,
		"setfcap": true, "mac_override": true, "mac_admin": true,
		"syslog": true, "wake_alarm": true, "block_suspend": true,
		"audit_read": true, "perfmon": true, "bpf": true, "checkpoint_restore": true,
	}
	capability2 = map[string]bool{
		"mac_override": true, "mac_admin": true, "syslog": true, "wake_alarm": true, "block_suspend": true,
		"audit_read": true, "perfmon": true, "bpf": true, "checkpoint_restore": true,
	}
)

type FileRule struct {
	Path  string
	Read  bool
	Write bool
	Map   bool
	Dir   bool
}

type Port struct {
	Protocol string
	Number   int32
}

type Model struct {
	Source               string
	Execs                []string
	Files                []FileRule
	Capabilities         []string
	Listen               []Port
	Connect              []Port
	DenyExecs            []string
	DenyFiles            []string
	DenyCapabilities     []string
	DenyListen           []Port
	DenyConnect          []Port
	Notes                []string
	OverrideAllowExecs   map[string]bool
	OverrideAllowFiles   map[string]bool
	OverrideAllowCaps    map[string]bool
	OverrideAllowListen  map[Port]bool
	OverrideAllowConnect map[Port]bool
	OverrideDenyExecs    map[string]bool
	OverrideDenyFiles    map[string]bool
	OverrideDenyCaps     map[string]bool
	OverrideDenyListen   map[Port]bool
	OverrideDenyConnect  map[Port]bool
}

type LSMFileOverride struct {
	Path string `json:"path"`
	Mode string `json:"mode,omitempty"`
}

type LSMOverrideSpec struct {
	Engine            string            `json:"engine,omitempty"`
	AllowExecs        []string          `json:"allowExecs,omitempty"`
	AllowFiles        []LSMFileOverride `json:"allowFiles,omitempty"`
	AllowCapabilities []string          `json:"allowCapabilities,omitempty"`
	AllowListenPorts  []Port            `json:"allowListenPorts,omitempty"`
	AllowConnectPorts []Port            `json:"allowConnectPorts,omitempty"`
	DenyExecs         []string          `json:"denyExecs,omitempty"`
	DenyFiles         []string          `json:"denyFiles,omitempty"`
	DenyCapabilities  []string          `json:"denyCapabilities,omitempty"`
	DenyListenPorts   []Port            `json:"denyListenPorts,omitempty"`
	DenyConnectPorts  []Port            `json:"denyConnectPorts,omitempty"`
}

type WorkloadTarget struct {
	Namespace string
	Kind      string
	Workload  string
	Container string
}

type ProfileIdentity struct {
	Target               WorkloadTarget
	SourceProfile        string
	SPOVersion           string
	SpecSHA256           string
	IDHash8              string
	SpecHash8            string
	Slug                 string
	ComplainName         string
	EnforceName          string
	SELinuxComplainName  string
	SELinuxEnforceName   string
	SELinuxComplainBlock string
	SELinuxEnforceBlock  string
	SELinuxComplainType  string
	SELinuxEnforceType   string
	Labels               map[string]string
	Annotations          map[string]string
}

type spoIdentityPayload struct {
	Container     string `json:"container"`
	Kind          string `json:"kind"`
	Namespace     string `json:"namespace"`
	SourceProfile string `json:"sourceProfile,omitempty"`
	Workload      string `json:"workload"`
}

type lsmProfileLine struct {
	ID              string `json:"id"`
	Dimension       string `json:"dimension"`
	InSBOB          bool   `json:"in_sbob"`
	LSMOverride     string `json:"lsm_override,omitempty"`
	SBOBSyntax      string `json:"sbob_syntax"`
	AppArmorSyntax  string `json:"apparmor_syntax"`
	SELinuxSyntax   string `json:"selinux_syntax"`
	AppArmorConvert bool   `json:"apparmor_convertible"`
	SELinuxConvert  bool   `json:"selinux_convertible"`
	AppArmorMapNote string `json:"apparmor_map_note"`
	SELinuxMapNote  string `json:"selinux_map_note"`
}

func IsEmptyLSMOverride(ov *LSMOverrideSpec) bool {
	if ov == nil {
		return true
	}
	return len(ov.AllowExecs) == 0 &&
		len(ov.AllowFiles) == 0 &&
		len(ov.AllowCapabilities) == 0 &&
		len(ov.AllowListenPorts) == 0 &&
		len(ov.AllowConnectPorts) == 0 &&
		len(ov.DenyExecs) == 0 &&
		len(ov.DenyFiles) == 0 &&
		len(ov.DenyCapabilities) == 0 &&
		len(ov.DenyListenPorts) == 0 &&
		len(ov.DenyConnectPorts) == 0
}

func MergeLSMOverrideDelta(prev, delta *LSMOverrideSpec) *LSMOverrideSpec {
	if IsEmptyLSMOverride(prev) {
		if delta == nil {
			return nil
		}
		cp := *delta
		return &cp
	}
	if IsEmptyLSMOverride(delta) {
		cp := *prev
		return &cp
	}
	allowExec := map[string]bool{}
	denyExec := map[string]bool{}
	for _, p := range prev.AllowExecs {
		if p != "" {
			allowExec[p] = true
		}
	}
	for _, p := range prev.DenyExecs {
		if p != "" {
			denyExec[p] = true
		}
	}
	for _, p := range delta.AllowExecs {
		if p != "" {
			allowExec[p] = true
			delete(denyExec, p)
		}
	}
	for _, p := range delta.DenyExecs {
		if p != "" {
			denyExec[p] = true
			delete(allowExec, p)
		}
	}

	allowFiles := map[string]string{}
	denyFiles := map[string]bool{}
	mergeMode := func(a, b string) string {
		r := strings.Contains(a, "r") || strings.Contains(b, "r")
		w := strings.Contains(a, "w") || strings.Contains(b, "w")
		m := strings.Contains(a, "m") || strings.Contains(b, "m")
		var sb strings.Builder
		if m {
			sb.WriteByte('m')
		}
		if r || (!w && m) {
			sb.WriteByte('r')
		}
		if w {
			sb.WriteByte('w')
		}
		if sb.Len() == 0 {
			return "r"
		}
		return sb.String()
	}
	for _, f := range prev.AllowFiles {
		if f.Path != "" {
			allowFiles[f.Path] = mergeMode("", strings.ToLower(f.Mode))
		}
	}
	for _, p := range prev.DenyFiles {
		if p != "" {
			denyFiles[p] = true
		}
	}
	for _, f := range delta.AllowFiles {
		if f.Path != "" {
			allowFiles[f.Path] = mergeMode(allowFiles[f.Path], strings.ToLower(f.Mode))
			delete(denyFiles, f.Path)
		}
	}
	for _, p := range delta.DenyFiles {
		if p != "" {
			denyFiles[p] = true
			delete(allowFiles, p)
		}
	}

	allowCaps := map[string]bool{}
	denyCaps := map[string]bool{}
	normCap := func(c string) string {
		return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c)), "cap_")
	}
	for _, c := range prev.AllowCapabilities {
		if n := normCap(c); n != "" {
			allowCaps[n] = true
		}
	}
	for _, c := range prev.DenyCapabilities {
		if n := normCap(c); n != "" {
			denyCaps[n] = true
		}
	}
	for _, c := range delta.AllowCapabilities {
		if n := normCap(c); n != "" {
			allowCaps[n] = true
			delete(denyCaps, n)
		}
	}
	for _, c := range delta.DenyCapabilities {
		if n := normCap(c); n != "" {
			denyCaps[n] = true
			delete(allowCaps, n)
		}
	}

	normPort := func(p Port) Port {
		pr := strings.ToLower(strings.TrimSpace(p.Protocol))
		if pr == "" {
			pr = "tcp"
		}
		return Port{Protocol: pr, Number: p.Number}
	}
	allowListen := map[Port]bool{}
	denyListen := map[Port]bool{}
	for _, p := range prev.AllowListenPorts {
		if p.Number > 0 {
			allowListen[normPort(p)] = true
		}
	}
	for _, p := range prev.DenyListenPorts {
		if p.Number > 0 {
			denyListen[normPort(p)] = true
		}
	}
	for _, p := range delta.AllowListenPorts {
		if p.Number > 0 {
			np := normPort(p)
			allowListen[np] = true
			delete(denyListen, np)
		}
	}
	for _, p := range delta.DenyListenPorts {
		if p.Number > 0 {
			np := normPort(p)
			denyListen[np] = true
			delete(allowListen, np)
		}
	}

	allowConnect := map[Port]bool{}
	denyConnect := map[Port]bool{}
	for _, p := range prev.AllowConnectPorts {
		if p.Number > 0 {
			allowConnect[normPort(p)] = true
		}
	}
	for _, p := range prev.DenyConnectPorts {
		if p.Number > 0 {
			denyConnect[normPort(p)] = true
		}
	}
	for _, p := range delta.AllowConnectPorts {
		if p.Number > 0 {
			np := normPort(p)
			allowConnect[np] = true
			delete(denyConnect, np)
		}
	}
	for _, p := range delta.DenyConnectPorts {
		if p.Number > 0 {
			np := normPort(p)
			denyConnect[np] = true
			delete(allowConnect, np)
		}
	}

	var outFiles []LSMFileOverride
	for _, p := range sortedKeys(allowFiles) {
		outFiles = append(outFiles, LSMFileOverride{Path: p, Mode: allowFiles[p]})
	}
	eng := delta.Engine
	if eng == "" {
		eng = prev.Engine
	}
	return &LSMOverrideSpec{
		Engine:            eng,
		AllowExecs:        sortedKeys(allowExec),
		AllowFiles:        outFiles,
		AllowCapabilities: sortedKeys(allowCaps),
		AllowListenPorts:  sortedPortKeys(allowListen),
		AllowConnectPorts: sortedPortKeys(allowConnect),
		DenyExecs:         sortedKeys(denyExec),
		DenyFiles:         sortedKeys(denyFiles),
		DenyCapabilities:  sortedKeys(denyCaps),
		DenyListenPorts:   sortedPortKeys(denyListen),
		DenyConnectPorts:  sortedPortKeys(denyConnect),
	}
}

func ApplyLSMOverride(base *Model, ov *LSMOverrideSpec) *Model {
	if base == nil || IsEmptyLSMOverride(ov) {
		return base
	}
	m := &Model{
		Source:               base.Source,
		Notes:                slices.Clone(base.Notes),
		OverrideAllowExecs:   map[string]bool{},
		OverrideAllowFiles:   map[string]bool{},
		OverrideAllowCaps:    map[string]bool{},
		OverrideAllowListen:  map[Port]bool{},
		OverrideAllowConnect: map[Port]bool{},
		OverrideDenyExecs:    map[string]bool{},
		OverrideDenyFiles:    map[string]bool{},
		OverrideDenyCaps:     map[string]bool{},
		OverrideDenyListen:   map[Port]bool{},
		OverrideDenyConnect:  map[Port]bool{},
	}

	sameSPOGlob := func(a, b string) bool {
		if a == b {
			return true
		}
		ga, errA := SPOGlob(a)
		gb, errB := SPOGlob(b)
		if errA != nil || errB != nil || len(ga) == 0 || len(gb) == 0 {
			return false
		}
		return slices.Equal(ga, gb)
	}

	baseExecSet := map[string]bool{}
	execSet := map[string]bool{}
	for _, p := range base.Execs {
		baseExecSet[p] = true
		execSet[p] = true
	}
	denyExecSet := map[string]bool{}
	for _, p := range base.DenyExecs {
		denyExecSet[p] = true
	}
	for _, p := range ov.DenyExecs {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "/") {
			matchedBase := false
			for existing := range execSet {
				if sameSPOGlob(existing, p) {
					delete(execSet, existing)
					if baseExecSet[existing] {
						matchedBase = true
					}
				}
			}
			denyExecSet[p] = true
			if matchedBase || baseExecSet[p] {
				m.OverrideDenyExecs[p] = true
			}
		}
	}
	for _, p := range ov.AllowExecs {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "/") {
			execSet[p] = true
			for existing := range denyExecSet {
				if sameSPOGlob(existing, p) {
					delete(denyExecSet, existing)
				}
			}
			if !baseExecSet[p] {
				m.OverrideAllowExecs[p] = true
			}
		}
	}
	m.Execs = sortedKeys(execSet)
	m.DenyExecs = sortedKeys(denyExecSet)

	baseFileMap := map[string]FileRule{}
	fileMap := map[string]*FileRule{}
	for _, f := range base.Files {
		baseFileMap[f.Path] = f
		cp := f
		fileMap[f.Path] = &cp
	}
	denyFileSet := map[string]bool{}
	for _, p := range base.DenyFiles {
		denyFileSet[p] = true
	}
	for _, p := range ov.DenyFiles {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "/") {
			matchedBase := false
			for existing := range fileMap {
				if sameSPOGlob(existing, p) {
					delete(fileMap, existing)
					if _, had := baseFileMap[existing]; had {
						matchedBase = true
					}
				}
			}
			denyFileSet[p] = true
			if matchedBase {
				m.OverrideDenyFiles[p] = true
			}
		}
	}
	for _, af := range ov.AllowFiles {
		p := strings.TrimSpace(af.Path)
		if !strings.HasPrefix(p, "/") {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(af.Mode))
		r := fileMap[p]
		_, hadBase := baseFileMap[p]
		if r == nil {
			r = &FileRule{Path: p}
			fileMap[p] = r
		}
		if strings.Contains(mode, "m") {
			r.Map = true
			r.Read = true
		}
		if strings.Contains(mode, "w") {
			r.Write = true
		}
		if strings.Contains(mode, "r") || (!r.Write && !r.Map) {
			r.Read = true
		}
		if strings.HasSuffix(p, "/") {
			r.Dir = true
		}
		delete(denyFileSet, p)
		if !hadBase {
			m.OverrideAllowFiles[p] = true
			if gs, gErr := SPOGlob(p); gErr == nil {
				for _, g := range gs {
					m.OverrideAllowFiles[g] = true
				}
			}
		}
	}
	for _, p := range sortedKeys(fileMap) {
		m.Files = append(m.Files, *fileMap[p])
	}
	m.DenyFiles = sortedKeys(denyFileSet)

	baseCapSet := map[string]bool{}
	capSet := map[string]bool{}
	for _, c := range base.Capabilities {
		baseCapSet[c] = true
		capSet[c] = true
	}
	denyCapSet := map[string]bool{}
	for _, c := range base.DenyCapabilities {
		denyCapSet[c] = true
	}
	for _, raw := range ov.DenyCapabilities {
		c := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "cap_")
		if c != "" {
			delete(capSet, c)
			denyCapSet[c] = true
			if baseCapSet[c] {
				m.OverrideDenyCaps[c] = true
			}
		}
	}
	for _, raw := range ov.AllowCapabilities {
		c := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "cap_")
		if c != "" {
			capSet[c] = true
			delete(denyCapSet, c)
			if !baseCapSet[c] {
				m.OverrideAllowCaps[c] = true
			}
		}
	}
	m.Capabilities = sortedKeys(capSet)
	m.DenyCapabilities = sortedKeys(denyCapSet)

	normPort := func(p Port) Port {
		pr := strings.ToLower(strings.TrimSpace(p.Protocol))
		if pr == "" {
			pr = "tcp"
		}
		return Port{Protocol: pr, Number: p.Number}
	}
	baseListen := map[Port]bool{}
	listenSet := map[Port]bool{}
	for _, p := range base.Listen {
		baseListen[p] = true
		listenSet[p] = true
	}
	denyListen := map[Port]bool{}
	for _, p := range base.DenyListen {
		denyListen[p] = true
	}
	for _, raw := range ov.DenyListenPorts {
		if raw.Number > 0 {
			p := normPort(raw)
			delete(listenSet, p)
			denyListen[p] = true
			if baseListen[p] {
				m.OverrideDenyListen[p] = true
			}
		}
	}
	for _, raw := range ov.AllowListenPorts {
		if raw.Number > 0 {
			p := normPort(raw)
			listenSet[p] = true
			delete(denyListen, p)
			if !baseListen[p] {
				m.OverrideAllowListen[p] = true
			}
		}
	}
	m.Listen = sortedPortKeys(listenSet)
	m.DenyListen = sortedPortKeys(denyListen)

	baseConnect := map[Port]bool{}
	connectSet := map[Port]bool{}
	for _, p := range base.Connect {
		baseConnect[p] = true
		connectSet[p] = true
	}
	denyConnect := map[Port]bool{}
	for _, p := range base.DenyConnect {
		denyConnect[p] = true
	}
	for _, raw := range ov.DenyConnectPorts {
		if raw.Number > 0 {
			p := normPort(raw)
			delete(connectSet, p)
			denyConnect[p] = true
			if baseConnect[p] {
				m.OverrideDenyConnect[p] = true
			}
		}
	}
	for _, raw := range ov.AllowConnectPorts {
		if raw.Number > 0 {
			p := normPort(raw)
			connectSet[p] = true
			delete(denyConnect, p)
			if !baseConnect[p] {
				m.OverrideAllowConnect[p] = true
			}
		}
	}
	m.Connect = sortedPortKeys(connectSet)
	m.DenyConnect = sortedPortKeys(denyConnect)
	return m
}

func FromProfile(shadow, subtract *sbob.RuntimeProfile) *Model {
	src := strings.TrimPrefix(shadow.Metadata.Namespace+"/"+shadow.Metadata.Name, "/")
	src = strings.NewReplacer("\n", " ", "\r", " ", "\x00", " ").Replace(src)
	m := &Model{Source: src}

	de, df, dc := collectSubtracts(shadow, subtract)

	execs := map[string]bool{}
	for _, e := range shadow.Spec.Execs {
		if !strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Path, "\n\r\x00") || match.UnmatchablePath(e.Path) {
			continue
		}
		if !de[e.Path] {
			execs[e.Path] = true
		}
		if len(e.Args) > 0 && strings.HasPrefix(e.Args[0], "/") && !strings.ContainsAny(e.Args[0], "\n\r\x00") && e.Args[0] != e.Path && !match.UnmatchablePath(e.Args[0]) && !de[e.Args[0]] {
			execs[e.Args[0]] = true
		}
	}
	m.Execs = sortedKeys(execs)

	files := map[string]*FileRule{}
	for _, o := range shadow.Spec.Opens {
		if !strings.HasPrefix(o.Path, "/") || strings.ContainsAny(o.Path, "\n\r\x00") || match.UnmatchablePath(o.Path) || df[o.Path] {
			continue
		}
		r := files[o.Path]
		if r == nil {
			r = &FileRule{Path: o.Path}
			files[o.Path] = r
		}
		wrote := false
		for _, fl := range o.Flags {
			switch {
			case writeFlags[fl]:
				wrote = true
			case fl == "MAPPED":
				r.Map = true
			case fl == "O_DIRECTORY":
				r.Dir = true
			}
			if fl == "O_RDONLY" || fl == "O_RDWR" || fl == "read" {
				r.Read = true
			}
		}
		if wrote {
			r.Write = true
		}
		if r.Read && isSharedObject(o.Path) {
			r.Map = true
		}
		if !r.Write && !r.Map {
			r.Read = true
		}
	}
	for _, p := range sortedKeys(files) {
		m.Files = append(m.Files, *files[p])
	}

	caps := map[string]bool{}
	for _, c := range shadow.Spec.Capabilities {
		norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c)), "cap_")
		if norm != "" && !dc[norm] {
			caps[norm] = true
		}
	}
	m.Capabilities = sortedKeys(caps)
	dl, dcPorts := collectSubtractedPorts(shadow, subtract)
	m.Listen = filterPorts(collectPorts(shadow.Spec.Ingress), dl)
	m.Connect = filterPorts(collectPorts(shadow.Spec.Egress), dcPorts)
	if len(de) > 0 {
		m.DenyExecs = sortedKeys(de)
	}
	if len(df) > 0 {
		m.DenyFiles = sortedKeys(df)
	}
	if len(dc) > 0 {
		m.DenyCapabilities = sortedKeys(dc)
	}
	if len(dl) > 0 {
		m.DenyListen = sortedPortKeys(dl)
	}
	if len(dcPorts) > 0 {
		m.DenyConnect = sortedPortKeys(dcPorts)
	}
	return m
}

func collectSubtracts(shadow, subtract *sbob.RuntimeProfile) (map[string]bool, map[string]bool, map[string]bool) {
	de, df, dc := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, src := range []*sbob.RuntimeProfile{shadow, subtract} {
		if src == nil || src.Spec.Subtract == nil {
			continue
		}
		for _, e := range src.Spec.Subtract.Execs {
			if strings.HasPrefix(e.Path, "/") && !strings.ContainsAny(e.Path, "\n\r\x00") && !match.UnmatchablePath(e.Path) && len(e.Args) == 0 && e.ArgsRegex == "" {
				de[e.Path] = true
			}
		}
		for _, o := range src.Spec.Subtract.Opens {
			if strings.HasPrefix(o.Path, "/") && !strings.ContainsAny(o.Path, "\n\r\x00") && !match.UnmatchablePath(o.Path) && len(o.Processes) == 0 {
				df[o.Path] = true
			}
		}
		for _, c := range src.Spec.Subtract.Capabilities {
			norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c)), "cap_")
			if norm != "" {
				dc[norm] = true
			}
		}
	}
	return de, df, dc
}

func isSharedObject(p string) bool {
	if strings.HasSuffix(p, ".so") {
		return true
	}
	idx := strings.Index(p, ".so.")
	return idx > 0
}

func collectPorts(neighbors []sbob.NetworkNeighbor) []Port {
	seen := map[Port]bool{}
	for _, n := range neighbors {
		for _, p := range n.Ports {
			if p.Port == nil {
				continue
			}
			proto := strings.ToLower(p.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			seen[Port{Protocol: proto, Number: *p.Port}] = true
		}
	}
	out := make([]Port, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Number < out[j].Number
	})
	return out
}

func collectSubtractedPorts(shadow, subtract *sbob.RuntimeProfile) (map[Port]bool, map[Port]bool) {
	dl, dc := map[Port]bool{}, map[Port]bool{}
	for _, src := range []*sbob.RuntimeProfile{shadow, subtract} {
		if src == nil || src.Spec.Subtract == nil {
			continue
		}
		for _, p := range collectPorts(src.Spec.Subtract.Ingress) {
			dl[p] = true
		}
		for _, p := range collectPorts(src.Spec.Subtract.Egress) {
			dc[p] = true
		}
	}
	return dl, dc
}

func filterPorts(in []Port, deny map[Port]bool) []Port {
	if len(deny) == 0 {
		return in
	}
	out := make([]Port, 0, len(in))
	for _, p := range in {
		if !deny[p] {
			out = append(out, p)
		}
	}
	return out
}

func sortedPortKeys(m map[Port]bool) []Port {
	out := make([]Port, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Number < out[j].Number
	})
	return out
}

type spoBuckets struct {
	execs     []string
	libs      []string
	readOnly  []string
	writeOnly []string
	readWrite []string
	libSet    map[string]bool
}

type spoAbstract struct {
	Executable *spoExecutable `json:"executable,omitempty"`
	Filesystem *spoFilesystem `json:"filesystem,omitempty"`
	Network    *spoNetwork    `json:"network,omitempty"`
	Capability *spoCapability `json:"capability,omitempty"`
}

type spoExecutable struct {
	AllowedExecutables []string `json:"allowedExecutables,omitempty"`
	AllowedLibraries   []string `json:"allowedLibraries,omitempty"`
}

type spoFilesystem struct {
	ReadOnlyPaths  []string `json:"readOnlyPaths,omitempty"`
	WriteOnlyPaths []string `json:"writeOnlyPaths,omitempty"`
	ReadWritePaths []string `json:"readWritePaths,omitempty"`
}

type spoNetwork struct {
	Protocols *spoProtocols `json:"allowedProtocols,omitempty"`
}

type spoProtocols struct {
	AllowTCP *bool `json:"allowTcp,omitempty"`
	AllowUDP *bool `json:"allowUdp,omitempty"`
}

type spoCapability struct {
	AllowedCapabilities []string `json:"allowedCapabilities,omitempty"`
}

func ComputeSpecSHA256(m *Model) (string, error) {
	if m == nil {
		return "", errors.New("nil LSM model")
	}
	buckets, err := collectSPOBuckets(m)
	if err != nil {
		return "", err
	}
	abs := buildSPOAbstract(m, buckets)
	var payload any = abs
	if len(m.Listen) > 0 || len(m.Connect) > 0 {
		payload = struct {
			spoAbstract
			Listen  []Port `json:"listen,omitempty"`
			Connect []Port `json:"connect,omitempty"`
		}{
			spoAbstract: abs,
			Listen:      m.Listen,
			Connect:     m.Connect,
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func BuildProfileIdentity(target WorkloadTarget, specSHA256, sourceProfile, spoVersion string) (ProfileIdentity, error) {
	canon, err := canonicalizeTarget(target)
	if err != nil {
		return ProfileIdentity{}, err
	}
	specHex := strings.ToLower(strings.TrimSpace(specSHA256))
	if len(specHex) != spoSHA256HexLen {
		return ProfileIdentity{}, fmt.Errorf("spec SHA-256 must be %d hex characters, got %d", spoSHA256HexLen, len(specHex))
	}
	if _, err := hex.DecodeString(specHex); err != nil {
		return ProfileIdentity{}, fmt.Errorf("invalid spec SHA-256 hex: %w", err)
	}
	idHash8 := hashTarget(canon)[:spoShortHashLen]
	specHash8 := specHex[:spoShortHashLen]
	slug := buildSlug(canon.Namespace, canon.Workload, canon.Container)
	prefix := "sbob-" + idHash8 + "-" + specHash8
	if slug != "" {
		prefix = "sbob-" + slug + "-" + idHash8 + "-" + specHash8
	}
	cName, eName := prefix+"-c", prefix+"-e"
	selSlug := strings.ReplaceAll(slug, "-", "_")
	selPrefix := "sbob_" + idHash8 + "_" + specHash8
	if selSlug != "" {
		selPrefix = "sbob_" + selSlug + "_" + idHash8 + "_" + specHash8
	}
	selCBlock := selPrefix + "_c"
	selEBlock := selPrefix + "_e"
	selCName := strings.ReplaceAll(selCBlock, "_", "-")
	selEName := strings.ReplaceAll(selEBlock, "_", "-")

	rawAnn, err := json.Marshal(spoIdentityPayload{
		Container:     canon.Container,
		Kind:          canon.Kind,
		Namespace:     canon.Namespace,
		SourceProfile: sourceProfile,
		Workload:      canon.Workload,
	})
	if err != nil {
		return ProfileIdentity{}, err
	}
	ann := map[string]string{
		conventions.AnnotationCreatedBy:    sourceProfile,
		conventions.AnnotationInstanceID:   string(rawAnn),
		conventions.AnnotationSpecChecksum: specHex,
	}
	if spoVersion != "" {
		ann[conventions.AnnotationToolVersion] = spoVersion
	}
	labels := map[string]string{
		conventions.LabelGenerator:            spoGeneratorValue,
		conventions.LabelWorkloadNamespace:    canon.Namespace,
		conventions.LabelWorkloadKind:         canon.Kind,
		conventions.LabelInstanceTemplateHash: idHash8 + "-" + specHash8,
	}
	return ProfileIdentity{
		Target:               canon,
		SourceProfile:        sourceProfile,
		SPOVersion:           spoVersion,
		SpecSHA256:           specHex,
		IDHash8:              idHash8,
		SpecHash8:            specHash8,
		Slug:                 slug,
		ComplainName:         cName,
		EnforceName:          eName,
		SELinuxComplainName:  selCName,
		SELinuxEnforceName:   selEName,
		SELinuxComplainBlock: selCBlock,
		SELinuxEnforceBlock:  selEBlock,
		SELinuxComplainType:  selCName + ".process",
		SELinuxEnforceType:   selEName + ".process",
		Labels:               labels,
		Annotations:          ann,
	}, nil
}

func CheckProfileCollision(expected WorkloadTarget, existingName string, existingAnnotations map[string]string) error {
	want, err := canonicalizeTarget(expected)
	if err != nil {
		return err
	}
	raw := existingAnnotations[conventions.AnnotationInstanceID]
	if raw == "" {
		return fmt.Errorf("profile %q missing %s annotation", existingName, conventions.AnnotationInstanceID)
	}
	var payload spoIdentityPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return fmt.Errorf("profile %q invalid %s annotation: %w", existingName, conventions.AnnotationInstanceID, err)
	}
	got, err := canonicalizeTarget(WorkloadTarget{
		Namespace: payload.Namespace,
		Kind:      payload.Kind,
		Workload:  payload.Workload,
		Container: payload.Container,
	})
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf(
			"profile %q collision: owned by %s/%s/%s/%s, refusing to overwrite for %s/%s/%s/%s",
			existingName,
			got.Namespace, got.Kind, got.Workload, got.Container,
			want.Namespace, want.Kind, want.Workload, want.Container,
		)
	}
	return nil
}

func BuildAppArmorUnstructured(m *Model, id ProfileIdentity, name string, complain bool) (*unstructured.Unstructured, error) {
	buckets, err := collectSPOBuckets(m)
	if err != nil {
		return nil, err
	}
	abs := buildSPOAbstract(m, buckets)
	rawAbs, err := json.Marshal(abs)
	if err != nil {
		return nil, err
	}
	var absMap map[string]any
	if err := json.Unmarshal(rawAbs, &absMap); err != nil {
		return nil, err
	}
	mode := "Enforce"
	if complain {
		mode = "Complain"
	}
	anns := copyStringMap(id.Annotations)
	warnings := computeSubtractAllowOverlaps(m, buckets, false)
	enforceDiffs := computeEnforceDifferences(m, buckets, false)
	anns[annEnforceOverlapWarnings] = buildOverlapLinesJSON(m, buckets, warnings)
	anns[annNotExpressedCount] = strconv.Itoa(len(m.Listen) + len(m.Connect))
	anns[annSubtractUnexpressedCount] = strconv.Itoa(len(warnings))
	anns[annSubtractOverlappingAllowCnt] = strconv.Itoa(len(warnings))
	anns[annEnforceDifferencesSummary] = marshalStringSliceJSON(enforceDiffs)

	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "security-profiles-operator.x-k8s.io/v1",
			"kind":       "AppArmorProfile",
			"metadata": map[string]any{
				"name": name,
			},
			"spec": map[string]any{
				"mode":     mode,
				"abstract": absMap,
			},
		},
	}
	obj.SetLabels(copyStringMap(id.Labels))
	obj.SetAnnotations(anns)
	return obj, nil
}

func BuildSELinuxUnstructured(m *Model, id ProfileIdentity, crName string, complain bool) (*unstructured.Unstructured, error) {
	buckets, err := collectSPOBuckets(m)
	if err != nil {
		return nil, err
	}
	anns := copyStringMap(id.Annotations)
	warnings := computeSubtractAllowOverlaps(m, buckets, true)
	enforceDiffs := computeEnforceDifferences(m, buckets, true)
	anns[annEnforceOverlapWarnings] = buildOverlapLinesJSON(m, buckets, warnings)
	anns[annNotExpressedCount] = strconv.Itoa(len(m.Execs) + len(m.Files) + countUDPEgressPorts(m.Connect))
	anns[annSubtractUnexpressedCount] = strconv.Itoa(len(m.DenyExecs) + len(m.DenyFiles) + countUDPEgressPorts(m.DenyConnect))
	anns[annSubtractOverlappingAllowCnt] = strconv.Itoa(len(warnings))
	anns[annEnforceDifferencesSummary] = marshalStringSliceJSON(enforceDiffs)

	mode := "Enforcing"
	if complain {
		mode = "Permissive"
	}
	inheritName := "container"
	if len(m.Listen)+len(m.Connect) > 0 {
		inheritName = "restricted_net_container"
	}
	spec := map[string]any{
		"mode": mode,
		"inherit": []any{
			map[string]any{
				"kind": "System",
				"name": inheritName,
			},
		},
	}

	allow := buildSELinuxAllowMap(m)
	if len(allow) > 0 {
		spec["allow"] = allow
	}

	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "security-profiles-operator.x-k8s.io/v1",
			"kind":       "SelinuxProfile",
			"metadata": map[string]any{
				"name": crName,
			},
			"spec": spec,
		},
	}
	obj.SetLabels(copyStringMap(id.Labels))
	obj.SetAnnotations(anns)
	return obj, nil
}

func buildSELinuxAllowMap(m *Model) map[string]any {
	allow := map[string]any{}
	var c1, c2 []any
	for _, c := range m.Capabilities {
		if capability2[c] {
			c2 = append(c2, c)
		} else {
			c1 = append(c1, c)
		}
	}
	if len(c1) > 0 || len(c2) > 0 {
		selfMap := map[string]any{}
		if len(c1) > 0 {
			selfMap["capability"] = c1
		}
		if len(c2) > 0 {
			selfMap["capability2"] = c2
		}
		allow["@self"] = selfMap
	}

	portPerms := map[string]map[string][]string{}
	addPortPerm := func(portType, sockClass, perm string) {
		byClass := portPerms[portType]
		if byClass == nil {
			byClass = map[string][]string{}
			portPerms[portType] = byClass
		}
		for _, existing := range byClass[sockClass] {
			if existing == perm {
				return
			}
		}
		byClass[sockClass] = append(byClass[sockClass], perm)
	}
	for _, p := range m.Listen {
		t := defaultSELinuxPortType(p.Number)
		cls := "tcp_socket"
		if p.Protocol == "udp" {
			cls = "udp_socket"
		}
		addPortPerm(t, cls, "name_bind")
	}
	for _, p := range m.Connect {
		if p.Protocol == "tcp" {
			t := defaultSELinuxPortType(p.Number)
			addPortPerm(t, "tcp_socket", "name_connect")
		}
	}
	for _, portType := range sortedKeys(portPerms) {
		classMap := map[string]any{}
		for _, sockClass := range sortedKeys(portPerms[portType]) {
			perms := portPerms[portType][sockClass]
			sort.Strings(perms)
			items := make([]any, 0, len(perms))
			for _, p := range perms {
				items = append(items, p)
			}
			classMap[sockClass] = items
		}
		allow[portType] = classMap
	}
	return allow
}

func defaultSELinuxPortType(n int32) string {
	switch {
	case n < 512:
		return "reserved_port_t"
	case n < 1024:
		return "hi_reserved_port_t"
	case n >= 32768 && n <= 60999:
		return "ephemeral_port_t"
	default:
		return "unreserved_port_t"
	}
}

func renderAppArmorDisplayGlob(sbobPath string) string {
	gs, err := SPOGlob(sbobPath)
	if err != nil || len(gs) == 0 {
		return sbobPath
	}
	for _, g := range gs {
		if strings.Contains(g, "/**/") || strings.HasSuffix(g, "/**") {
			return g
		}
	}
	return gs[len(gs)-1]
}

func buildOverlapLinesJSON(m *Model, b spoBuckets, warnings []string) string {
	var lines []lsmProfileLine
	ovAllowExecSPO := map[string]bool{}
	for e := range m.OverrideAllowExecs {
		ovAllowExecSPO[e] = true
		if gs, gErr := SPOGlob(e); gErr == nil {
			for _, g := range gs {
				ovAllowExecSPO[g] = true
			}
		}
	}
	for i, p := range b.execs {
		ovTag := ""
		aaNote := "= Match"
		if ovAllowExecSPO[p] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("exec-%d", i),
			Dimension:       "exec",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "exec: " + p,
			AppArmorSyntax:  p + " ix,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (exec)",
		})
	}
	for i, p := range m.DenyExecs {
		aaGlob := renderAppArmorDisplayGlob(p)
		ovTag := ""
		aaNote := "≠ Subtracted (default-deny)"
		if m.OverrideDenyExecs[p] {
			ovTag = "deny"
			aaNote = "≠ Blocked by LSM override (in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-exec-%d", i),
			Dimension:       "exec",
			InSBOB:          false,
			LSMOverride:     ovTag,
			SBOBSyntax:      "exec: " + p,
			AppArmorSyntax:  aaGlob + " ix,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (exec)",
		})
	}
	for i, p := range b.libs {
		ovTag := ""
		aaNote := "= Match"
		if m.OverrideAllowFiles[p] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("lib-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "file: " + p + " [mr]",
			AppArmorSyntax:  p + " mr,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (lib)",
		})
	}
	for i, p := range b.readOnly {
		ovTag := ""
		aaNote := "= Match"
		if m.OverrideAllowFiles[p] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("ro-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "file: " + p + " [r]",
			AppArmorSyntax:  p + " r,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range b.writeOnly {
		ovTag := ""
		aaNote := "= Match"
		if m.OverrideAllowFiles[p] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("wo-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "file: " + p + " [w]",
			AppArmorSyntax:  p + " w,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range b.readWrite {
		ovTag := ""
		aaNote := "= Match"
		if m.OverrideAllowFiles[p] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("rw-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "file: " + p + " [rw]",
			AppArmorSyntax:  p + " rw,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range m.DenyFiles {
		aaGlob := renderAppArmorDisplayGlob(p)
		ovTag := ""
		aaNote := "≠ Subtracted (default-deny)"
		if m.OverrideDenyFiles[p] {
			ovTag = "deny"
			aaNote = "≠ Blocked by LSM override (in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-file-%d", i),
			Dimension:       "file",
			InSBOB:          false,
			LSMOverride:     ovTag,
			SBOBSyntax:      "file: " + p + " [r]",
			AppArmorSyntax:  aaGlob + " r,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, c := range m.Capabilities {
		selCapClass := "capability"
		if capability2[c] {
			selCapClass = "capability2"
		}
		ovTag := ""
		aaNote := "= Match"
		selNote := "= Match"
		if m.OverrideAllowCaps[c] {
			ovTag = "allow"
			aaNote = "≠ Allowed by LSM override (not in SBoB)"
			selNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("cap-%d", i),
			Dimension:       "cap",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      "cap: [" + c + "]",
			AppArmorSyntax:  "capability " + c + ",",
			SELinuxSyntax:   "(allow process process (" + selCapClass + " (" + c + ")))",
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  selNote,
		})
	}
	for i, c := range m.DenyCapabilities {
		selCapClass := "capability"
		if capability2[c] {
			selCapClass = "capability2"
		}
		ovTag := ""
		aaNote := "≠ Subtracted"
		selNote := "≠ Subtracted"
		if m.OverrideDenyCaps[c] {
			ovTag = "deny"
			aaNote = "≠ Blocked by LSM override (in SBoB)"
			selNote = "≠ Blocked by LSM override (in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-cap-%d", i),
			Dimension:       "cap",
			InSBOB:          false,
			LSMOverride:     ovTag,
			SBOBSyntax:      "cap: [" + c + "]",
			AppArmorSyntax:  "capability " + c + ",",
			SELinuxSyntax:   "(allow process process (" + selCapClass + " (" + c + ")))",
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  selNote,
		})
	}
	for i, p := range m.Listen {
		t := defaultSELinuxPortType(p.Number)
		cls := "tcp_socket"
		if p.Protocol == "udp" {
			cls = "udp_socket"
		}
		ovTag := ""
		selNote := "= Match"
		if m.OverrideAllowListen[p] {
			ovTag = "allow"
			selNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("listen-%d", i),
			Dimension:       "port",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      fmt.Sprintf("port: %s listen :%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet " + p.Protocol + ",",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (%s (name_bind)))", t, cls),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "≠ Coarse (proto-wide)",
			SELinuxMapNote:  selNote,
		})
	}
	for i, p := range m.DenyListen {
		t := defaultSELinuxPortType(p.Number)
		cls := "tcp_socket"
		if p.Protocol == "udp" {
			cls = "udp_socket"
		}
		ovTag := ""
		aaNote := "≠ Subtracted"
		selNote := "≠ Subtracted"
		if m.OverrideDenyListen[p] {
			ovTag = "deny"
			aaNote = "≠ Blocked by LSM override (in SBoB)"
			selNote = "≠ Blocked by LSM override (in SBoB)"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-listen-%d", i),
			Dimension:       "port",
			InSBOB:          false,
			LSMOverride:     ovTag,
			SBOBSyntax:      fmt.Sprintf("port: %s listen :%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet " + p.Protocol + ",",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (%s (name_bind)))", t, cls),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  selNote,
		})
	}
	for i, p := range m.Connect {
		ovTag := ""
		selNote := "= Match"
		if m.OverrideAllowConnect[p] {
			ovTag = "allow"
			selNote = "≠ Allowed by LSM override (not in SBoB)"
		}
		if p.Protocol != "tcp" {
			lines = append(lines, lsmProfileLine{
				ID:              fmt.Sprintf("connect-%d", i),
				Dimension:       "port",
				InSBOB:          true,
				LSMOverride:     ovTag,
				SBOBSyntax:      fmt.Sprintf("port: %s connect :%d", p.Protocol, p.Number),
				AppArmorSyntax:  "network inet " + p.Protocol + ",",
				SELinuxSyntax:   "—",
				AppArmorConvert: true,
				SELinuxConvert:  false,
				AppArmorMapNote: "≠ Coarse (proto-wide)",
				SELinuxMapNote:  "AppArmor-only (UDP connect)",
			})
			continue
		}
		t := defaultSELinuxPortType(p.Number)
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("connect-%d", i),
			Dimension:       "port",
			InSBOB:          true,
			LSMOverride:     ovTag,
			SBOBSyntax:      fmt.Sprintf("port: %s connect :%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet tcp,",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (tcp_socket (name_connect)))", t),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "≠ Coarse (proto-wide)",
			SELinuxMapNote:  selNote,
		})
	}
	for i, p := range m.DenyConnect {
		ovTag := ""
		aaNote := "≠ Subtracted"
		selNote := "≠ Subtracted"
		if m.OverrideDenyConnect[p] {
			ovTag = "deny"
			aaNote = "≠ Blocked by LSM override (in SBoB)"
			selNote = "≠ Blocked by LSM override (in SBoB)"
		}
		if p.Protocol != "tcp" {
			lines = append(lines, lsmProfileLine{
				ID:              fmt.Sprintf("sub-connect-%d", i),
				Dimension:       "port",
				InSBOB:          false,
				LSMOverride:     ovTag,
				SBOBSyntax:      fmt.Sprintf("port: %s connect :%d", p.Protocol, p.Number),
				AppArmorSyntax:  "network inet " + p.Protocol + ",",
				SELinuxSyntax:   "—",
				AppArmorConvert: true,
				SELinuxConvert:  false,
				AppArmorMapNote: aaNote,
				SELinuxMapNote:  "AppArmor-only (UDP connect)",
			})
			continue
		}
		t := defaultSELinuxPortType(p.Number)
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-connect-%d", i),
			Dimension:       "port",
			InSBOB:          false,
			LSMOverride:     ovTag,
			SBOBSyntax:      fmt.Sprintf("port: %s connect :%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet tcp,",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (tcp_socket (name_connect)))", t),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: aaNote,
			SELinuxMapNote:  selNote,
		})
	}
	wOut := warnings
	if wOut == nil {
		wOut = []string{}
	}
	payload := struct {
		Warnings []string         `json:"warnings"`
		Lines    []lsmProfileLine `json:"lines"`
	}{
		Warnings: wOut,
		Lines:    lines,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func SPOGlob(path string) ([]string, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("path %q must be absolute", path)
	}
	if slices.Contains(strings.Split(path, "/"), "..") {
		return nil, fmt.Errorf("path %q contains directory traversal", path)
	}
	if path == "/" {
		return []string{"/"}, nil
	}
	segs := strings.Split(path, "/")
	midStars := 0
	for i := 1; i < len(segs)-1; i++ {
		if segs[i] == "*" {
			midStars++
		}
	}
	if midStars > 4 {
		return nil, fmt.Errorf("path %q has %d mid-path wildcards (at most 4 supported)", path, midStars)
	}
	prefixes := []string{""}
	for idx, s := range segs[1:] {
		last := idx == len(segs)-2
		if s == "*" && last {
			next := make([]string, 0, len(prefixes))
			for _, pre := range prefixes {
				next = append(next, pre+"/**")
			}
			prefixes = next
			continue
		}
		if s == "*" {
			var next []string
			for _, pre := range prefixes {
				next = append(next, pre, pre+"/**")
			}
			prefixes = next
			continue
		}
		segStr, err := spoLiteralOrDynSegment(path, s)
		if err != nil {
			return nil, err
		}
		next := make([]string, 0, len(prefixes))
		for _, pre := range prefixes {
			next = append(next, pre+"/"+segStr)
		}
		prefixes = next
	}
	var out []string
	for _, g := range prefixes {
		if g == "" {
			g = "/"
		}
		if !spoStrictPathRe.MatchString(g) || slices.Contains(strings.Split(g, "/"), "..") {
			return nil, fmt.Errorf("path %q rendered as %q outside SPO allowed pattern", path, g)
		}
		out = append(out, g)
	}
	return uniqueSorted(out), nil
}

func spoLiteralOrDynSegment(path, s string) (string, error) {
	if s == "**" {
		return "**", nil
	}
	normSeg := s
	if strings.Contains(normSeg, "?*") || strings.Contains(normSeg, "*") {
		normSeg = strings.ReplaceAll(normSeg, "?*", dynWildcard)
		normSeg = strings.ReplaceAll(normSeg, "*", dynWildcard)
		for strings.Contains(normSeg, dynWildcard+dynWildcard) {
			normSeg = strings.ReplaceAll(normSeg, dynWildcard+dynWildcard, dynWildcard)
		}
	}
	parts := []string{normSeg}
	if !strings.Contains(normSeg, dynWildcard+dynWildcard) {
		parts = strings.Split(normSeg, dynWildcard)
	}
	var seg strings.Builder
	for j, part := range parts {
		if j > 0 {
			seg.WriteString("?*")
		}
		for _, r := range part {
			valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_.+@ -", r)
			if !valid {
				return "", fmt.Errorf("path %q contains character %q outside SPO allowed pattern", path, r)
			}
			seg.WriteRune(r)
		}
	}
	return seg.String(), nil
}

func collectSPOBuckets(m *Model) (spoBuckets, error) {
	var errs []error
	seenBad := map[string]bool{}
	for _, c := range m.Capabilities {
		if !spoValidCapabilities[c] {
			errs = append(errs, fmt.Errorf("capability %q is not supported by SPO AppArmorProfile", c))
		}
	}
	b := spoBuckets{libSet: map[string]bool{}}
	execSet := map[string]bool{}
	for _, e := range m.Execs {
		execSet[e] = true
		gs, err := SPOGlob(e)
		if err != nil {
			if !seenBad[e] {
				seenBad[e] = true
				errs = append(errs, err)
			}
			continue
		}
		b.execs = append(b.execs, gs...)
	}
	for _, f := range m.Files {
		gs, err := SPOGlob(f.Path)
		if err != nil {
			if !seenBad[f.Path] {
				seenBad[f.Path] = true
				errs = append(errs, err)
			}
			continue
		}
		b.addFileRule(f, gs, execSet[f.Path])
	}
	if len(errs) > 0 {
		return spoBuckets{}, errors.Join(errs...)
	}
	b.execs = uniqueSorted(b.execs)
	b.libs = uniqueSorted(b.libs)
	b.readOnly = uniqueSorted(b.readOnly)
	b.writeOnly = uniqueSorted(b.writeOnly)
	b.readWrite = uniqueSorted(b.readWrite)
	return b, nil
}

func (b *spoBuckets) addFileRule(f FileRule, gs []string, isExec bool) {
	if f.Map {
		for _, g := range gs {
			b.libSet[g] = true
			b.libs = append(b.libs, g)
		}
		if f.Write {
			b.readWrite = append(b.readWrite, gs...)
		}
		return
	}
	if f.Dir {
		for _, g := range gs {
			if !strings.HasSuffix(g, "**") {
				b.readOnly = append(b.readOnly, strings.TrimRight(g, "/")+"/")
			} else if !f.Write && !isExec {
				b.readOnly = append(b.readOnly, g)
			}
		}
		if !f.Write {
			return
		}
	}
	if isExec {
		if !f.Write {
			return
		}
		if f.Read {
			b.readWrite = append(b.readWrite, gs...)
			return
		}
		b.writeOnly = append(b.writeOnly, gs...)
		return
	}
	switch {
	case f.Read && f.Write:
		b.readWrite = append(b.readWrite, gs...)
	case f.Write:
		b.writeOnly = append(b.writeOnly, gs...)
	case f.Read:
		b.readOnly = append(b.readOnly, gs...)
	}
}

func buildSPOAbstract(m *Model, b spoBuckets) spoAbstract {
	var abs spoAbstract
	if len(b.execs)+len(b.libs) > 0 {
		abs.Executable = &spoExecutable{AllowedExecutables: b.execs, AllowedLibraries: b.libs}
	}
	if len(b.readOnly)+len(b.writeOnly)+len(b.readWrite) > 0 {
		abs.Filesystem = &spoFilesystem{ReadOnlyPaths: b.readOnly, WriteOnlyPaths: b.writeOnly, ReadWritePaths: b.readWrite}
	}
	tcp, udp := hasProto(m, "tcp"), hasProto(m, "udp")
	if tcp || udp {
		p := &spoProtocols{}
		if tcp {
			t := true
			p.AllowTCP = &t
		}
		if udp {
			u := true
			p.AllowUDP = &u
		}
		abs.Network = &spoNetwork{Protocols: p}
	}
	if len(m.Capabilities) > 0 {
		abs.Capability = &spoCapability{AllowedCapabilities: slices.Clone(m.Capabilities)}
	}
	return abs
}

func hasProto(m *Model, proto string) bool {
	for _, p := range m.Listen {
		if p.Protocol == proto {
			return true
		}
	}
	for _, p := range m.Connect {
		if p.Protocol == proto {
			return true
		}
	}
	return false
}

func canonicalizeTarget(t WorkloadTarget) (WorkloadTarget, error) {
	out := WorkloadTarget{
		Namespace: strings.TrimSpace(t.Namespace),
		Kind:      strings.ToLower(strings.TrimSpace(t.Kind)),
		Workload:  strings.TrimSpace(t.Workload),
		Container: strings.TrimSpace(t.Container),
	}
	if !isDNS1123Label(out.Namespace) {
		return WorkloadTarget{}, fmt.Errorf("SPO target namespace %q is not a valid DNS-1123 label", out.Namespace)
	}
	if !isDNS1123Label(out.Kind) {
		return WorkloadTarget{}, fmt.Errorf("SPO target kind %q is not a valid DNS-1123 label", out.Kind)
	}
	if out.Workload == "" || len(out.Workload) > spoMaxSubdomainLen || strings.IndexByte(out.Workload, 0) >= 0 {
		return WorkloadTarget{}, fmt.Errorf("SPO target workload %q is invalid", out.Workload)
	}
	if out.Container == "" || len(out.Container) > spoMaxLabelLen || strings.IndexByte(out.Container, 0) >= 0 {
		return WorkloadTarget{}, fmt.Errorf("SPO target container %q is invalid", out.Container)
	}
	return out, nil
}

func isDNS1123Label(s string) bool {
	if s == "" || len(s) > spoMaxLabelLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		if c != '-' || i == 0 || i == len(s)-1 {
			return false
		}
	}
	return true
}

func hashTarget(t WorkloadTarget) string {
	tuple := fmt.Sprintf(
		"%d:%s\x00%d:%s\x00%d:%s\x00%d:%s",
		len(t.Namespace), t.Namespace,
		len(t.Kind), t.Kind,
		len(t.Workload), t.Workload,
		len(t.Container), t.Container,
	)
	sum := sha256.Sum256([]byte(tuple))
	return hex.EncodeToString(sum[:])
}

func buildSlug(namespace, workload, container string) string {
	raw := namespace + "-" + workload + "-" + container
	var b strings.Builder
	prevDash := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
			continue
		}
		if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if len(s) > spoMaxSlugLen {
		s = s[:spoMaxSlugLen]
	}
	return strings.TrimRight(s, "-")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(in))
	for _, s := range in {
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func marshalStringSliceJSON(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func countUDPEgressPorts(ports []Port) int {
	n := 0
	for _, p := range ports {
		if p.Protocol != "tcp" {
			n++
		}
	}
	return n
}

func unexpressedAppArmorPortSubtracts(m *Model) int {
	n := 0
	for _, p := range m.DenyListen {
		if hasProto(m, p.Protocol) {
			n++
		}
	}
	for _, p := range m.DenyConnect {
		if hasProto(m, p.Protocol) {
			n++
		}
	}
	return n
}

type namedPathGroup struct {
	name  string
	paths []string
}

func computeSubtractAllowOverlaps(m *Model, b spoBuckets, isSELinux bool) []string {
	var out []string
	if isSELinux {
		for _, dp := range m.DenyListen {
			dt := defaultSELinuxPortType(dp.Number)
			for _, ap := range m.Listen {
				if ap.Protocol == dp.Protocol && defaultSELinuxPortType(ap.Number) == dt {
					out = append(out, fmt.Sprintf("subtract port %s listen :%d shares SELinux type %s with allowed port :%d", dp.Protocol, dp.Number, dt, ap.Number))
					break
				}
			}
		}
		for _, dp := range m.DenyConnect {
			if dp.Protocol != "tcp" {
				continue
			}
			dt := defaultSELinuxPortType(dp.Number)
			for _, ap := range m.Connect {
				if ap.Protocol == "tcp" && defaultSELinuxPortType(ap.Number) == dt {
					out = append(out, fmt.Sprintf("subtract port tcp connect :%d shares SELinux type %s with allowed port :%d", dp.Number, dt, ap.Number))
					break
				}
			}
		}
		return out
	}

	for _, subExec := range m.DenyExecs {
		if hits := matchingSPOGlobs(subExec, b.execs); len(hits) > 0 {
			out = append(out, fmt.Sprintf("subtract exec %s overlaps allowedExecutables (%s)", subExec, strings.Join(hits, ", ")))
		}
	}
	groups := []namedPathGroup{
		{"readWritePaths", b.readWrite},
		{"writeOnlyPaths", b.writeOnly},
		{"allowedExecutables", b.execs},
		{"readOnlyPaths", b.readOnly},
		{"allowedLibraries", b.libs},
	}
	for _, subFile := range m.DenyFiles {
		if hits := matchingNamedGroups(subFile, groups); len(hits) > 0 {
			out = append(out, fmt.Sprintf("subtract file %s overlaps %s", subFile, strings.Join(hits, ", ")))
		}
	}
	for _, dp := range m.DenyListen {
		if hasProto(m, dp.Protocol) {
			out = append(out, fmt.Sprintf("subtract port %s listen :%d remains permitted by coarse AppArmor %s rule", dp.Protocol, dp.Number, dp.Protocol))
		}
	}
	for _, dp := range m.DenyConnect {
		if hasProto(m, dp.Protocol) {
			out = append(out, fmt.Sprintf("subtract port %s connect :%d remains permitted by coarse AppArmor %s rule", dp.Protocol, dp.Number, dp.Protocol))
		}
	}
	return out
}

func computeEnforceDifferences(m *Model, b spoBuckets, isSELinux bool) []string {
	var out []string
	if isSELinux {
		if pathRules := len(m.Execs) + len(m.Files); pathRules > 0 {
			out = append(out, fmt.Sprintf("%d SBoB exec/file rules are enforced by AppArmor only (SELinux enforces domain, capabilities, and ports)", pathRules))
		}
		return out
	}
	for _, ov := range spoDenyOverlaps(b) {
		out = append(out, ov+" in Block mode")
	}
	if slices.Contains(m.Capabilities, "sys_rawio") {
		out = append(out, "capability sys_rawio grants mount, remount, umount, /sbin/fsck, and /sbin/fsck.ext4")
	}
	return out
}

func matchingSPOGlobs(sbobPath string, globs []string) []string {
	var hits []string
	for _, g := range globs {
		if sbobOverlapsSPOGlob(sbobPath, g) {
			hits = append(hits, g)
		}
	}
	return hits
}

func matchingNamedGroups(sbobPath string, groups []namedPathGroup) []string {
	var hits []string
	for _, grp := range groups {
		for _, g := range matchingSPOGlobs(sbobPath, grp.paths) {
			hits = append(hits, grp.name+" "+g)
		}
	}
	return hits
}

func spoDenyOverlaps(b spoBuckets) []string {
	checks := []struct {
		field   string
		paths   []string
		allowed []namedPathGroup
	}{
		{
			field:   "readOnlyPaths",
			paths:   b.readOnly,
			allowed: []namedPathGroup{{"writeOnlyPaths", b.writeOnly}, {"readWritePaths", b.readWrite}},
		},
		{
			field: "writeOnlyPaths",
			paths: b.writeOnly,
			allowed: []namedPathGroup{
				{"readOnlyPaths", b.readOnly},
				{"readWritePaths", b.readWrite},
				{"allowedExecutables", b.execs},
				{"allowedLibraries", b.libs},
			},
		},
	}
	tokCache := map[string][]globTok{}
	toks := func(g string) []globTok {
		if t, ok := tokCache[g]; ok {
			return t
		}
		t := parseSPOGlobTokens(g)
		tokCache[g] = t
		return t
	}
	var out []string
	for _, c := range checks {
		for _, denied := range c.paths {
			dt := toks(denied)
			for _, grp := range c.allowed {
				for _, allowed := range grp.paths {
					if tokensOverlap(dt, toks(allowed)) {
						out = append(out, fmt.Sprintf("%s %s denies %s %s", c.field, denied, grp.name, allowed))
					}
				}
			}
		}
	}
	return out
}

type tokKind uint8

const (
	tokLit tokKind = iota
	tokSegOne
	tokSegStar
	tokAnyStar
)

type globTok struct {
	kind tokKind
	lit  byte
}

func parseSPOGlobTokens(glob string) []globTok {
	var out []globTok
	for i := 0; i < len(glob); i++ {
		afterSlash := i > 0 && glob[i-1] == '/'
		switch {
		case strings.HasPrefix(glob[i:], "**"):
			if afterSlash {
				out = append(out, globTok{kind: tokSegOne}, globTok{kind: tokAnyStar})
			} else {
				out = append(out, globTok{kind: tokAnyStar})
			}
			i++
		case glob[i] == '*':
			if afterSlash {
				out = append(out, globTok{kind: tokSegOne}, globTok{kind: tokSegStar})
			} else {
				out = append(out, globTok{kind: tokSegStar})
			}
		case glob[i] == '?':
			out = append(out, globTok{kind: tokSegOne})
		case strings.HasPrefix(glob[i:], "@{") && strings.Contains(glob[i:], "}"):
			out = append(out, globTok{kind: tokSegStar})
			i += strings.IndexByte(glob[i:], '}')
		default:
			out = append(out, globTok{kind: tokLit, lit: glob[i]})
		}
	}
	return out
}

func parseSBoBVariants(path string) [][]globTok {
	if path == "/" {
		return [][]globTok{{{kind: tokLit, lit: '/'}}}
	}
	segs := strings.Split(path, "/")
	variants := [][]globTok{nil}
	for idx, s := range segs[1:] {
		last := idx == len(segs)-2
		switch {
		case s == "*" && last:
			variants = appendGlobToksAll(variants, globTok{kind: tokLit, lit: '/'}, globTok{kind: tokSegOne}, globTok{kind: tokAnyStar})
		case s == "*":
			var next [][]globTok
			for _, v := range variants {
				zero := slices.Clone(v)
				many := append(slices.Clone(v), globTok{kind: tokLit, lit: '/'}, globTok{kind: tokSegOne}, globTok{kind: tokAnyStar})
				next = append(next, zero, many)
			}
			variants = next
		case s == "**":
			variants = appendGlobToksAll(variants, globTok{kind: tokLit, lit: '/'}, globTok{kind: tokSegOne}, globTok{kind: tokAnyStar})
		default:
			normSeg := s
			if strings.Contains(normSeg, "?*") || strings.Contains(normSeg, "*") {
				normSeg = strings.ReplaceAll(normSeg, "?*", dynWildcard)
				normSeg = strings.ReplaceAll(normSeg, "*", dynWildcard)
				for strings.Contains(normSeg, dynWildcard+dynWildcard) {
					normSeg = strings.ReplaceAll(normSeg, dynWildcard+dynWildcard, dynWildcard)
				}
			}
			parts := []string{normSeg}
			if !strings.Contains(normSeg, dynWildcard+dynWildcard) {
				parts = strings.Split(normSeg, dynWildcard)
			}
			segToks := []globTok{{kind: tokLit, lit: '/'}}
			for j, part := range parts {
				if j > 0 {
					segToks = append(segToks, globTok{kind: tokSegOne}, globTok{kind: tokSegStar})
				}
				for k := 0; k < len(part); k++ {
					segToks = append(segToks, globTok{kind: tokLit, lit: part[k]})
				}
			}
			variants = appendGlobToksAll(variants, segToks...)
		}
		if len(variants) > 32 {
			variants = variants[:32]
		}
	}
	for i := range variants {
		if len(variants[i]) == 0 {
			variants[i] = []globTok{{kind: tokLit, lit: '/'}}
		}
	}
	return variants
}

func appendGlobToksAll(variants [][]globTok, extra ...globTok) [][]globTok {
	out := make([][]globTok, 0, len(variants))
	for _, v := range variants {
		out = append(out, append(slices.Clone(v), extra...))
	}
	return out
}

func sbobOverlapsSPOGlob(sbobPath, spoGlob string) bool {
	gt := parseSPOGlobTokens(spoGlob)
	for _, st := range parseSBoBVariants(sbobPath) {
		if tokensOverlap(st, gt) {
			return true
		}
	}
	return false
}

func tokensOverlap(a, b []globTok) bool {
	na, nb := len(a), len(b)
	stride := nb + 1
	visited := make([]bool, (na+1)*stride)
	type state struct{ i, j int }
	queue := make([]state, 0, 64)
	push := func(i, j int) {
		idx := i*stride + j
		if !visited[idx] {
			visited[idx] = true
			queue = append(queue, state{i, j})
		}
	}
	push(0, 0)
	for head := 0; head < len(queue); head++ {
		i, j := queue[head].i, queue[head].j
		if i == na && j == nb {
			return true
		}
		if i < na && (a[i].kind == tokSegStar || a[i].kind == tokAnyStar) {
			push(i+1, j)
		}
		if j < nb && (b[j].kind == tokSegStar || b[j].kind == tokAnyStar) {
			push(i, j+1)
		}
		if i < na && j < nb {
			for _, ch := range witnessBytes(a[i], b[j]) {
				ni, okA := stepGlobTok(a[i], i, ch)
				nj, okB := stepGlobTok(b[j], j, ch)
				if okA && okB {
					push(ni, nj)
				}
			}
		}
	}
	return false
}

func stepGlobTok(t globTok, pos int, ch byte) (int, bool) {
	switch t.kind {
	case tokLit:
		return pos + 1, ch == t.lit
	case tokSegOne:
		return pos + 1, ch != '/'
	case tokSegStar:
		return pos, ch != '/'
	case tokAnyStar:
		return pos, true
	default:
		return 0, false
	}
}

func witnessBytes(ta, tb globTok) []byte {
	out := []byte{'/'}
	if ta.kind == tokLit && ta.lit != '/' {
		out = append(out, ta.lit)
	}
	if tb.kind == tokLit && tb.lit != '/' && tb.lit != ta.lit {
		out = append(out, tb.lit)
	}
	for _, w := range []byte{'a', 'b', 'c'} {
		if !slices.Contains(out, w) {
			out = append(out, w)
			break
		}
	}
	return out
}
