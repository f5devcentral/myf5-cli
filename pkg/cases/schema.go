package cases

import (
	"fmt"
	"strings"
	"time"
)

// DefaultReasonsForContact mirrors the live MyF5 Case Management API reasonsForContact list
// for offline fallback when case metadata could not be fetched.
var DefaultReasonsForContact = []string{
	"Account Related",
	"General Problem",
	"Informational",
	"Other",
	"Proactive",
	"Security Related",
	"Subscription / Licensing",
}

// DefaultPreferredContactMethods mirrors the live MyF5 Case Management API preferredContactMethods list.
var DefaultPreferredContactMethods = []string{
	"Email",
	"Mobile",
	"Phone",
}

// CaseMetadataSchema holds the structured validation schema parsed from GET /case-management/v1/cases/metadata.
type CaseMetadataSchema struct {
	ProductFamilies         []string
	ProductsByFamily        map[string][]string
	VersionsByFamilyProduct map[string][]string
	Priorities              []string
	ReasonsForContact       []string
	PreferredContactMethods []string
	TimeZones               []string
	CloudProviders          []string
}

func familyProductKey(family, product string) string {
	return strings.ToLower(strings.TrimSpace(family)) + "\x00" + strings.ToLower(strings.TrimSpace(product))
}

// ParseMetadataSchema converts a raw CaseMetadataResponse into a typed CaseMetadataSchema.
// Returns nil if resp or resp.Data is nil/empty.
func ParseMetadataSchema(resp *CaseMetadataResponse) *CaseMetadataSchema {
	if resp == nil || len(resp.Data) == 0 {
		return nil
	}

	schema := &CaseMetadataSchema{
		ProductsByFamily:        make(map[string][]string),
		VersionsByFamilyProduct: make(map[string][]string),
		Priorities:              extractStringSlice(resp.Data["priorities"]),
		ReasonsForContact:       extractStringSlice(resp.Data["reasonsForContact"]),
		PreferredContactMethods: extractStringSlice(resp.Data["preferredContactMethods"]),
		TimeZones:               extractStringSlice(resp.Data["timeZones"]),
		CloudProviders:          extractStringSlice(resp.Data["cloudProviders"]),
	}

	if rawFamilies, ok := resp.Data["prodFamilies"].([]interface{}); ok {
		for _, item := range rawFamilies {
			fm, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			famName := strings.TrimSpace(asString(fm["name"]))
			if famName == "" {
				continue
			}
			schema.ProductFamilies = append(schema.ProductFamilies, famName)

			if rawProds, ok := fm["products"].([]interface{}); ok {
				for _, pItem := range rawProds {
					pm, ok := pItem.(map[string]interface{})
					if !ok {
						continue
					}
					prodName := strings.TrimSpace(asString(pm["name"]))
					if prodName == "" {
						continue
					}
					schema.ProductsByFamily[famName] = append(schema.ProductsByFamily[famName], prodName)
					versions := extractStringSlice(pm["versions"])
					schema.VersionsByFamilyProduct[familyProductKey(famName, prodName)] = versions
				}
			}
		}
	}

	if len(schema.ProductFamilies) == 0 && len(schema.Priorities) == 0 && len(schema.ReasonsForContact) == 0 &&
		len(schema.PreferredContactMethods) == 0 && len(schema.TimeZones) == 0 {
		return nil
	}
	return schema
}

func extractStringSlice(raw interface{}) []string {
	list, ok := raw.([]interface{})
	if !ok {
		if ss, ok2 := raw.([]string); ok2 {
			out := make([]string, 0, len(ss))
			for _, s := range ss {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
			return out
		}
		return nil
	}
	out := make([]string, 0, len(list))
	for _, elem := range list {
		if s := strings.TrimSpace(asString(elem)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func asString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func matchInSlice(candidates []string, val string) (string, bool) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", false
	}
	for _, c := range candidates {
		if c == trimmed {
			return c, true
		}
	}
	for _, c := range candidates {
		if strings.EqualFold(c, trimmed) {
			return c, true
		}
	}
	return "", false
}

// HasProductFamily reports whether family exists in the discovered schema and returns its canonical name.
func (s *CaseMetadataSchema) HasProductFamily(family string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.ProductFamilies, family)
}

// ProductsFor returns the discovered products belonging to family.
func (s *CaseMetadataSchema) ProductsFor(family string) []string {
	if s == nil {
		return nil
	}
	canonFam, ok := s.HasProductFamily(family)
	if !ok {
		return nil
	}
	return s.ProductsByFamily[canonFam]
}

// HasProduct reports whether product exists under family in the discovered schema.
func (s *CaseMetadataSchema) HasProduct(family, product string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.ProductsFor(family), product)
}

// VersionsFor returns the discovered version list for (family, product).
func (s *CaseMetadataSchema) VersionsFor(family, product string) []string {
	if s == nil {
		return nil
	}
	canonFam, ok := s.HasProductFamily(family)
	if !ok {
		return nil
	}
	canonProd, ok := s.HasProduct(canonFam, product)
	if !ok {
		return nil
	}
	return s.VersionsByFamilyProduct[familyProductKey(canonFam, canonProd)]
}

// HasVersion reports whether version is in the discovered schema's version list for (family, product).
// If the product has an empty version list in the schema, returns ("", false) so callers never blindly
// assume an unlisted version is schema-confirmed.
func (s *CaseMetadataSchema) HasVersion(family, product, version string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.VersionsFor(family, product), version)
}

// HasPriority reports whether priority exists in the discovered schema.
func (s *CaseMetadataSchema) HasPriority(priority string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.Priorities, priority)
}

// HasReasonForContact reports whether reason exists in the discovered schema.
func (s *CaseMetadataSchema) HasReasonForContact(reason string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.ReasonsForContact, reason)
}

// HasContactMethod reports whether method exists in the discovered schema.
func (s *CaseMetadataSchema) HasContactMethod(method string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.PreferredContactMethods, method)
}

// HasTimeZone reports whether tz exists in the discovered schema.
func (s *CaseMetadataSchema) HasTimeZone(tz string) (string, bool) {
	if s == nil {
		return "", false
	}
	return matchInSlice(s.TimeZones, tz)
}

// MatchSystemTimeZone finds a schema-valid timezone matching the local system offset and zone name.
// Returns "" if no entry in the discovered schema matches (never fabricates an unlisted string).
func (s *CaseMetadataSchema) MatchSystemTimeZone(now time.Time) string {
	if s == nil || len(s.TimeZones) == 0 {
		return ""
	}
	zoneName, offsetSecs := now.Zone()
	absSecs := offsetSecs
	sign := "+"
	if absSecs < 0 {
		sign = "-"
		absSecs = -absSecs
	}
	hours := absSecs / 3600
	mins := (absSecs % 3600) / 60

	var prefix string
	if offsetSecs == 0 {
		prefix = "(GMT 0:00)"
	} else {
		prefix = fmt.Sprintf("(GMT %s%d:%02d)", sign, hours, mins)
	}

	var fallback string
	for _, tz := range s.TimeZones {
		if !strings.HasPrefix(tz, prefix) {
			continue
		}
		if fallback == "" {
			fallback = tz
		}
		if zoneName != "" && (strings.Contains(tz, " "+zoneName+" ") || strings.HasSuffix(tz, " "+zoneName)) {
			return tz
		}
	}
	return fallback
}

// ValidatePayload checks a case creation payload against all populated lists in the discovered schema.
func (s *CaseMetadataSchema) ValidatePayload(payload map[string]interface{}) []string {
	if s == nil {
		return nil
	}
	var errs []string
	getStr := func(k string) string {
		v, _ := payload[k].(string)
		return strings.TrimSpace(v)
	}

	fam := getStr("productFamily")
	prod := getStr("product")
	ver := getStr("version")

	if len(s.ProductFamilies) > 0 && fam != "" {
		if _, ok := s.HasProductFamily(fam); !ok {
			errs = append(errs, fmt.Sprintf("productFamily %q is not in MyF5 schema (valid: %s)", fam, strings.Join(s.ProductFamilies, ", ")))
		} else if prod != "" {
			prods := s.ProductsFor(fam)
			if len(prods) > 0 {
				if _, ok := s.HasProduct(fam, prod); !ok {
					errs = append(errs, fmt.Sprintf("product %q is not a valid product under family %q in MyF5 schema", prod, fam))
				} else if ver != "" {
					vers := s.VersionsFor(fam, prod)
					if len(vers) > 0 {
						if _, ok := s.HasVersion(fam, prod, ver); !ok {
							errs = append(errs, fmt.Sprintf("version %q is not in MyF5 schema for %s / %s", ver, fam, prod))
						}
					}
				}
			}
		}
	}
	if len(s.Priorities) > 0 {
		if p := getStr("priority"); p != "" {
			if _, ok := s.HasPriority(p); !ok {
				errs = append(errs, fmt.Sprintf("priority %q is not in MyF5 schema", p))
			}
		}
	}
	if len(s.ReasonsForContact) > 0 {
		if r := getStr("reasonForContact"); r != "" {
			if _, ok := s.HasReasonForContact(r); !ok {
				errs = append(errs, fmt.Sprintf("reasonForContact %q is not in MyF5 schema", r))
			}
		}
	}
	if len(s.PreferredContactMethods) > 0 {
		if m := getStr("preferredContactMethod"); m != "" {
			if _, ok := s.HasContactMethod(m); !ok {
				errs = append(errs, fmt.Sprintf("preferredContactMethod %q is not in MyF5 schema (valid: %s)", m, strings.Join(s.PreferredContactMethods, ", ")))
			}
		}
	}
	if len(s.TimeZones) > 0 {
		if tz := getStr("timezone"); tz != "" {
			if _, ok := s.HasTimeZone(tz); !ok {
				errs = append(errs, fmt.Sprintf("timezone %q is not in MyF5 schema", tz))
			}
		}
	}
	return errs
}
