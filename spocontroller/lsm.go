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
	Source           string
	Execs            []string
	Files            []FileRule
	Capabilities     []string
	Listen           []Port
	Connect          []Port
	DenyExecs        []string
	DenyFiles        []string
	DenyCapabilities []string
	DenyListen       []Port
	DenyConnect      []Port
	Notes            []string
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
	SBOBSyntax      string `json:"sbob_syntax"`
	AppArmorSyntax  string `json:"apparmor_syntax"`
	SELinuxSyntax   string `json:"selinux_syntax"`
	AppArmorConvert bool   `json:"apparmor_convertible"`
	SELinuxConvert  bool   `json:"selinux_convertible"`
	AppArmorMapNote string `json:"apparmor_map_note"`
	SELinuxMapNote  string `json:"selinux_map_note"`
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
	raw, err := json.Marshal(abs)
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
	anns[annEnforceOverlapWarnings] = buildOverlapLinesJSON(m, buckets)
	anns[annSubtractUnexpressedCount] = strconv.Itoa(len(m.DenyExecs) + len(m.DenyFiles) + len(m.DenyCapabilities))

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
	anns[annEnforceOverlapWarnings] = buildOverlapLinesJSON(m, buckets)
	anns[annNotExpressedCount] = strconv.Itoa(len(m.Execs) + len(m.Files))
	anns[annSubtractUnexpressedCount] = strconv.Itoa(len(m.DenyExecs) + len(m.DenyFiles) + len(m.DenyCapabilities))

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

func buildOverlapLinesJSON(m *Model, b spoBuckets) string {
	var lines []lsmProfileLine
	for i, p := range b.execs {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("exec-%d", i),
			Dimension:       "exec",
			InSBOB:          true,
			SBOBSyntax:      "exec: " + p,
			AppArmorSyntax:  p + " ix,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "AppArmor-only (exec)",
		})
	}
	for i, p := range m.DenyExecs {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-exec-%d", i),
			Dimension:       "exec",
			InSBOB:          false,
			SBOBSyntax:      "exec: " + p,
			AppArmorSyntax:  p + " ix,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "≠ Subtracted",
			SELinuxMapNote:  "AppArmor-only (exec)",
		})
	}
	for i, p := range b.libs {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("lib-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			SBOBSyntax:      "file: " + p + " [mr]",
			AppArmorSyntax:  p + " mr,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "AppArmor-only (lib)",
		})
	}
	for i, p := range b.readOnly {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("ro-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			SBOBSyntax:      "file: " + p + " [r]",
			AppArmorSyntax:  p + " r,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range b.writeOnly {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("wo-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			SBOBSyntax:      "file: " + p + " [w]",
			AppArmorSyntax:  p + " w,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range b.readWrite {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("rw-%d", i),
			Dimension:       "file",
			InSBOB:          true,
			SBOBSyntax:      "file: " + p + " [rw]",
			AppArmorSyntax:  p + " rw,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, p := range m.DenyFiles {
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-file-%d", i),
			Dimension:       "file",
			InSBOB:          false,
			SBOBSyntax:      "file: " + p + " [r]",
			AppArmorSyntax:  p + " r,",
			SELinuxSyntax:   "—",
			AppArmorConvert: true,
			SELinuxConvert:  false,
			AppArmorMapNote: "≠ Subtracted",
			SELinuxMapNote:  "AppArmor-only (path)",
		})
	}
	for i, c := range m.Capabilities {
		selCapClass := "capability"
		if capability2[c] {
			selCapClass = "capability2"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("cap-%d", i),
			Dimension:       "cap",
			InSBOB:          true,
			SBOBSyntax:      "cap: [" + c + "]",
			AppArmorSyntax:  "capability " + c + ",",
			SELinuxSyntax:   "(allow process process (" + selCapClass + " (" + c + ")))",
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "= Match",
			SELinuxMapNote:  "= Match",
		})
	}
	for i, c := range m.DenyCapabilities {
		selCapClass := "capability"
		if capability2[c] {
			selCapClass = "capability2"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("sub-cap-%d", i),
			Dimension:       "cap",
			InSBOB:          false,
			SBOBSyntax:      "cap: [" + c + "]",
			AppArmorSyntax:  "capability " + c + ",",
			SELinuxSyntax:   "(allow process process (" + selCapClass + " (" + c + ")))",
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "≠ Subtracted",
			SELinuxMapNote:  "≠ Subtracted",
		})
	}
	for i, p := range m.Listen {
		t := defaultSELinuxPortType(p.Number)
		cls := "tcp_socket"
		if p.Protocol == "udp" {
			cls = "udp_socket"
		}
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("listen-%d", i),
			Dimension:       "port",
			InSBOB:          true,
			SBOBSyntax:      fmt.Sprintf("port: %s/%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet " + p.Protocol + ",",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (%s (name_bind)))", t, cls),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "≠ Coarse (proto-wide)",
			SELinuxMapNote:  "= Match",
		})
	}
	for i, p := range m.Connect {
		if p.Protocol != "tcp" {
			continue
		}
		t := defaultSELinuxPortType(p.Number)
		lines = append(lines, lsmProfileLine{
			ID:              fmt.Sprintf("connect-%d", i),
			Dimension:       "port",
			InSBOB:          true,
			SBOBSyntax:      fmt.Sprintf("port: %s/%d", p.Protocol, p.Number),
			AppArmorSyntax:  "network inet tcp,",
			SELinuxSyntax:   fmt.Sprintf("(allow process %s (tcp_socket (name_connect)))", t),
			AppArmorConvert: true,
			SELinuxConvert:  true,
			AppArmorMapNote: "≠ Coarse (proto-wide)",
			SELinuxMapNote:  "= Match",
		})
	}
	payload := struct {
		Warnings []string         `json:"warnings"`
		Lines    []lsmProfileLine `json:"lines"`
	}{
		Warnings: []string{},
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
	parts := []string{s}
	if !strings.Contains(s, dynWildcard+dynWildcard) {
		parts = strings.Split(s, dynWildcard)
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
