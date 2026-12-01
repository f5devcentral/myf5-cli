package f5os

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	// RoleVELOSPartition identifies an F5OS-C VELOS Chassis Partition.
	RoleVELOSPartition = "VELOS Chassis Partition"
	// RoleVELOSController identifies an F5OS-C VELOS System Controller.
	RoleVELOSController = "VELOS System Controller"
	// RoleRSeries identifies an F5OS-A rSeries appliance.
	RoleRSeries = "rSeries (F5OS-A)"
	// RoleUnknown is used when F5OS responds but specific role markers are absent.
	RoleUnknown = "F5OS"
)

// Component represents a hardware component reported by openconfig-platform:components.
type Component struct {
	Name        string `json:"name"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`
	SerialNo    string `json:"serialNo,omitempty"`
	PartNo      string `json:"partNo,omitempty"`
}

// SystemInfo holds discovered F5OS platform metadata, software versions, and hardware serial numbers.
type SystemInfo struct {
	Role                  string            `json:"role,omitempty"`
	ProductFamily         string            `json:"productFamily,omitempty"`
	Product               string            `json:"product,omitempty"`
	Version               string            `json:"version,omitempty"`
	ServiceVersion        string            `json:"serviceVersion,omitempty"`
	OSVersion             string            `json:"osVersion,omitempty"`
	BladeOSVersion        string            `json:"bladeOsVersion,omitempty"`
	ControllerOSVersion   string            `json:"controllerOsVersion,omitempty"`
	ISOVersion            string            `json:"isoVersion,omitempty"`
	Hostname              string            `json:"hostname,omitempty"`
	PartitionName         string            `json:"partitionName,omitempty"`
	PartitionID           int               `json:"partitionId,omitempty"`
	MgmtIPv4              string            `json:"mgmtIpv4,omitempty"`
	ControllerIPv4        string            `json:"controllerIpv4,omitempty"`
	ControllerDescription string            `json:"controllerDescription,omitempty"`
	PlatformType          string            `json:"platformType,omitempty"`
	ChassisSerialNumber   string            `json:"chassisSerialNumber,omitempty"`
	Components            []Component       `json:"components,omitempty"`
	CaseAttributes        map[string]string `json:"caseAttributes,omitempty"`
	Source                string            `json:"source,omitempty"`
}

func isPlaceholder(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return v == "" || v == "-" || v == "--" || v == "none" || v == "n/a" || v == "null" || v == "unknown"
}

func stripNamespace(key string) string {
	if idx := strings.LastIndex(key, ":"); idx >= 0 {
		return key[idx+1:]
	}
	return key
}

// DeriveRole computes Role, ProductFamily, Product, and canonical Version from parsed fields.
func (s *SystemInfo) DeriveRole() {
	if s == nil {
		return
	}
	s.ProductFamily = "F5OS"

	ctrlDescUpper := strings.ToUpper(s.ControllerDescription)
	platUpper := strings.ToUpper(s.PlatformType)

	switch {
	case s.BladeOSVersion != "" || s.PartitionName != "" || s.PartitionID > 0:
		s.Role = RoleVELOSPartition
		s.Product = "F5OS-C"
	case s.ControllerOSVersion != "" || strings.Contains(ctrlDescUpper, "VELOS") || strings.Contains(ctrlDescUpper, "VIPRION") || strings.Contains(platUpper, "VELOS"):
		s.Role = RoleVELOSController
		s.Product = "F5OS-C"
	case s.OSVersion != "" || s.ServiceVersion != "" || s.ISOVersion != "":
		s.Role = RoleRSeries
		s.Product = "F5OS-A"
	default:
		s.Role = RoleUnknown
		s.Product = "F5OS"
	}

	if s.Version == "" {
		for _, v := range []string{s.ServiceVersion, s.OSVersion, s.BladeOSVersion, s.ControllerOSVersion, s.ISOVersion} {
			if !isPlaceholder(v) {
				s.Version = strings.TrimSpace(v)
				break
			}
		}
	}
}

// PreferredSerialNumber returns the chassis/appliance serial number if present,
// otherwise the best hardware component serial number (chassis -> appliance -> controller -> blade -> first non-empty).
func (s *SystemInfo) PreferredSerialNumber() string {
	if s == nil {
		return ""
	}
	if !isPlaceholder(s.ChassisSerialNumber) {
		return strings.TrimSpace(s.ChassisSerialNumber)
	}
	priorities := []string{"chassis", "appliance", "controller-1", "controller", "blade-1", "blade"}
	for _, prefix := range priorities {
		for _, comp := range s.Components {
			if isPlaceholder(comp.SerialNo) {
				continue
			}
			if strings.Contains(strings.ToLower(comp.Name), prefix) {
				return strings.TrimSpace(comp.SerialNo)
			}
		}
	}
	for _, comp := range s.Components {
		if !isPlaceholder(comp.SerialNo) {
			return strings.TrimSpace(comp.SerialNo)
		}
	}
	return ""
}

// PreferredHostname returns Hostname, falling back to PartitionName if Hostname is unset.
func (s *SystemInfo) PreferredHostname() string {
	if s == nil {
		return ""
	}
	if !isPlaceholder(s.Hostname) {
		return strings.TrimSpace(s.Hostname)
	}
	if !isPlaceholder(s.PartitionName) {
		return strings.TrimSpace(s.PartitionName)
	}
	return ""
}

// StripBuildSuffix strips numeric build identifiers from F5OS version strings
// (e.g. "1.8.2-28311" -> "1.8.2") while preserving release qualifiers like "1.8.2-HR1".
func StripBuildSuffix(version string) string {
	v := strings.TrimSpace(version)
	if idx := strings.IndexByte(v, '-'); idx > 0 {
		suffix := v[idx+1:]
		allDigits := len(suffix) > 0
		for _, r := range suffix {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return v[:idx]
		}
	}
	return v
}

// PopulateCaseAttributes populates standard F5 Support Case creation attributes
// aligned with the live MyF5 Case Management API schema (productFamily="BIG-IP", product="F5OS").
func (s *SystemInfo) PopulateCaseAttributes() {
	if s == nil {
		return
	}
	s.DeriveRole()
	s.CaseAttributes = map[string]string{
		"productFamily": "BIG-IP",
		"product":       "F5OS",
		"version":       StripBuildSuffix(s.Version),
		"serialNumber":  s.PreferredSerialNumber(),
		"hostName":      s.PreferredHostname(),
	}
}

// Summary formats SystemInfo into a clean human-readable multi-line report.
func (s *SystemInfo) Summary() string {
	if s == nil {
		return "No F5OS system information available.\n"
	}
	var b strings.Builder
	b.WriteString("F5OS Appliance Information:\n")
	if s.Role != "" {
		b.WriteString(fmt.Sprintf("  Role:               %s\n", s.Role))
	}
	if s.Product != "" {
		b.WriteString(fmt.Sprintf("  Product:            %s\n", s.Product))
	}
	if s.Version != "" {
		b.WriteString(fmt.Sprintf("  Version:            %s\n", s.Version))
	}
	if s.ServiceVersion != "" && s.ServiceVersion != s.Version {
		b.WriteString(fmt.Sprintf("  Service Version:    %s\n", s.ServiceVersion))
	}
	if s.OSVersion != "" && s.OSVersion != s.Version {
		b.WriteString(fmt.Sprintf("  OS Version:         %s\n", s.OSVersion))
	}
	if s.BladeOSVersion != "" && s.BladeOSVersion != s.Version {
		b.WriteString(fmt.Sprintf("  Blade OS Version:   %s\n", s.BladeOSVersion))
	}
	if s.ControllerOSVersion != "" && s.ControllerOSVersion != s.Version {
		b.WriteString(fmt.Sprintf("  Controller OS Ver:  %s\n", s.ControllerOSVersion))
	}
	if s.ISOVersion != "" && s.ISOVersion != s.Version {
		b.WriteString(fmt.Sprintf("  ISO Version:        %s\n", s.ISOVersion))
	}
	if s.ControllerDescription != "" {
		b.WriteString(fmt.Sprintf("  Hardware:           %s\n", s.ControllerDescription))
	}
	if s.PlatformType != "" {
		b.WriteString(fmt.Sprintf("  Platform Type:      %s\n", s.PlatformType))
	}
	if s.PartitionName != "" || s.PartitionID > 0 {
		if s.PartitionName != "" && s.PartitionID > 0 {
			b.WriteString(fmt.Sprintf("  Partition:          %s (id %d)\n", s.PartitionName, s.PartitionID))
		} else if s.PartitionName != "" {
			b.WriteString(fmt.Sprintf("  Partition:          %s\n", s.PartitionName))
		} else {
			b.WriteString(fmt.Sprintf("  Partition ID:       %d\n", s.PartitionID))
		}
	}
	if s.Hostname != "" {
		b.WriteString(fmt.Sprintf("  Hostname:           %s\n", s.Hostname))
	}
	if s.MgmtIPv4 != "" {
		b.WriteString(fmt.Sprintf("  Management IP:      %s\n", s.MgmtIPv4))
	}
	if s.ControllerIPv4 != "" {
		b.WriteString(fmt.Sprintf("  Controller IP:      %s\n", s.ControllerIPv4))
	}
	if sn := s.PreferredSerialNumber(); sn != "" {
		b.WriteString(fmt.Sprintf("  Serial Number:      %s\n", sn))
	}
	if len(s.Components) > 0 {
		b.WriteString("  Components:\n")
		for _, comp := range s.Components {
			details := []string{}
			if comp.SerialNo != "" {
				details = append(details, "serial="+comp.SerialNo)
			}
			if comp.PartNo != "" {
				details = append(details, "part="+comp.PartNo)
			}
			if comp.Description != "" {
				details = append(details, comp.Description)
			}
			if len(details) > 0 {
				b.WriteString(fmt.Sprintf("    - %-16s (%s)\n", comp.Name, strings.Join(details, ", ")))
			} else {
				b.WriteString(fmt.Sprintf("    - %s\n", comp.Name))
			}
		}
	}
	if s.Source != "" {
		b.WriteString(fmt.Sprintf("  Source:             %s\n", s.Source))
	}
	if len(s.CaseAttributes) > 0 {
		b.WriteString("\nCase Creation Attributes (F5 Support):\n")
		keys := make([]string, 0, len(s.CaseAttributes))
		for k := range s.CaseAttributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("  %-18s: %s\n", k, s.CaseAttributes[k]))
		}
	}
	return b.String()
}

// Ready verifies F5OS RESTCONF reachability, authenticates via X-Auth-Token (with :8888 -> :443 fallback),
// and returns basic version and role metadata.
func (c *Client) Ready(ctx context.Context) (*SystemInfo, error) {
	c.authMu.Lock()
	var versionBody []byte
	var err error
	if len(c.authToken) == 0 && c.hasPassword() {
		versionBody, err = c.loginLocked(ctx)
		c.authMu.Unlock()
		if err != nil {
			return nil, err
		}
	} else {
		c.authMu.Unlock()
		status, body, reqErr := c.doYangJSON(ctx, http.MethodGet, "openconfig-system:system/f5-system-version:version", nil)
		if reqErr != nil {
			return nil, reqErr
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("F5OS ready check returned HTTP %d: %s", status, summarizeRestconfError(body))
		}
		versionBody = body
	}

	info := &SystemInfo{
		Source: fmt.Sprintf("f5os: %s (%s)", c.Host, c.DataURL("")),
	}
	parseVersionJSON(versionBody, info)

	// Best-effort query of system state so Ready accurately distinguishes VELOS Partition, Controller, and rSeries.
	if status, stateBody, stateErr := c.doYangJSON(ctx, http.MethodGet, "openconfig-system:system/state", nil); stateErr == nil && status == http.StatusOK {
		parseSystemStateJSON(stateBody, info)
	}

	info.DeriveRole()
	info.PopulateCaseAttributes()
	return info, nil
}

// GetSystemInfo retrieves full F5OS version, system state, role, and hardware component serial numbers.
func (c *Client) GetSystemInfo(ctx context.Context) (*SystemInfo, error) {
	info, err := c.Ready(ctx)
	if err != nil {
		return nil, err
	}

	// Hardware components & serials (best-effort; auth errors or context cancellations propagate).
	status, compBody, compErr := c.doYangJSON(ctx, http.MethodGet, "openconfig-platform:components", nil)
	if compErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else if status == http.StatusOK {
		parseComponentsJSON(compBody, info)
	}

	info.DeriveRole()
	info.PopulateCaseAttributes()
	return info, nil
}

func parseVersionJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}
	walkMapStrings(raw, func(key, val string) {
		if isPlaceholder(val) {
			return
		}
		switch strings.ToLower(stripNamespace(key)) {
		case "service-version":
			if info.ServiceVersion == "" {
				info.ServiceVersion = val
			}
		case "os-version":
			if info.OSVersion == "" {
				info.OSVersion = val
			}
		case "blade-os-version":
			if info.BladeOSVersion == "" {
				info.BladeOSVersion = val
			}
		case "controller-os-version":
			if info.ControllerOSVersion == "" {
				info.ControllerOSVersion = val
			}
		case "iso-version":
			if info.ISOVersion == "" {
				info.ISOVersion = val
			}
		}
	})
}

func parseSystemStateJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}
	walkMapValues(raw, func(key string, val any) {
		k := strings.ToLower(stripNamespace(key))
		switch k {
		case "hostname":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.Hostname == "" {
				info.Hostname = s
			}
		case "partition-name":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.PartitionName == "" {
				info.PartitionName = s
			}
		case "partition-id":
			if n, ok := parseIntValue(val); ok && n > 0 && info.PartitionID == 0 {
				info.PartitionID = n
			}
		case "mgmt-ipv4", "mgmt-ip":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.MgmtIPv4 == "" {
				info.MgmtIPv4 = s
			}
		case "controller-ipv4":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.ControllerIPv4 == "" {
				info.ControllerIPv4 = s
			}
		case "controller-description":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.ControllerDescription == "" {
				info.ControllerDescription = s
			}
		case "platform-type":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.PlatformType == "" {
				info.PlatformType = s
			}
		case "chassis-serial", "chassis-serial-number", "serial-number", "appliance-serial":
			if s := stringifyScalar(val); !isPlaceholder(s) && info.ChassisSerialNumber == "" {
				info.ChassisSerialNumber = s
			}
		}
	})
}

func parseComponentsJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}

	var compList []any
	if wrapper, ok := raw["openconfig-platform:components"].(map[string]any); ok {
		if list, ok := wrapper["component"].([]any); ok {
			compList = list
		}
	} else if list, ok := raw["component"].([]any); ok {
		compList = list
	} else if list, ok := raw["openconfig-platform:component"].([]any); ok {
		compList = list
	}

	for _, item := range compList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		comp := Component{
			Name: strings.TrimSpace(stringifyScalar(m["name"])),
		}
		if state, ok := m["state"].(map[string]any); ok {
			for k, v := range state {
				s := strings.TrimSpace(stringifyScalar(v))
				if isPlaceholder(s) {
					continue
				}
				switch strings.ToLower(stripNamespace(k)) {
				case "serial-no":
					comp.SerialNo = s
				case "part-no":
					comp.PartNo = s
				case "type":
					comp.Type = s
				case "description":
					comp.Description = s
				}
			}
		}
		if comp.Name != "" || comp.SerialNo != "" || comp.PartNo != "" {
			info.Components = append(info.Components, comp)
			if info.ChassisSerialNumber == "" && comp.SerialNo != "" &&
				(strings.Contains(strings.ToLower(comp.Name), "chassis") || strings.Contains(strings.ToLower(comp.Type), "chassis")) {
				info.ChassisSerialNumber = comp.SerialNo
			}
		}
	}
}

func walkMapStrings(m map[string]any, fn func(key, val string)) {
	for k, v := range m {
		switch t := v.(type) {
		case string:
			fn(k, strings.TrimSpace(t))
		case map[string]any:
			walkMapStrings(t, fn)
		case []any:
			for _, elem := range t {
				if sub, ok := elem.(map[string]any); ok {
					walkMapStrings(sub, fn)
				}
			}
		}
	}
}

func walkMapValues(m map[string]any, fn func(key string, val any)) {
	for k, v := range m {
		switch t := v.(type) {
		case map[string]any:
			walkMapValues(t, fn)
		case []any:
			for _, elem := range t {
				if sub, ok := elem.(map[string]any); ok {
					walkMapValues(sub, fn)
				}
			}
		default:
			fn(k, v)
		}
	}
}

func stringifyScalar(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	default:
		return ""
	}
}

func parseIntValue(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case int:
		return t, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		if err == nil {
			return n, true
		}
	}
	return 0, false
}
