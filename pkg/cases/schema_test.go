package cases

import (
	"testing"
	"time"
)

func sampleMetadataResponse() *CaseMetadataResponse {
	return &CaseMetadataResponse{
		Data: map[string]interface{}{
			"prodFamilies": []interface{}{
				map[string]interface{}{
					"name": "BIG-IP",
					"products": []interface{}{
						map[string]interface{}{
							"name":     "BIG-IP LTM",
							"versions": []interface{}{"17.5.1", "17.1.1"},
						},
						map[string]interface{}{
							"name":     "BIG-IQ",
							"versions": []interface{}{"8.4.0"},
						},
						map[string]interface{}{
							"name":     "F5OS",
							"versions": []interface{}{"2.0.0", "1.8.2"},
						},
					},
				},
				map[string]interface{}{
					"name": "NGINX",
					"products": []interface{}{
						map[string]interface{}{
							"name":     "NGINX Plus",
							"versions": []interface{}{"R32"},
						},
					},
				},
			},
			"priorities": []interface{}{
				PrioritySiteDown,
				PrioritySiteAtRisk,
				PriorityPerformanceDegraded,
				PriorityGeneralAssistance,
			},
			"reasonsForContact":       []interface{}{"Account Related", "General Problem", "Security Related"},
			"preferredContactMethods": []interface{}{"Email", "Mobile", "Phone"},
			"timeZones": []interface{}{
				"(GMT -5:00) EST - Eastern Standard Time",
				"(GMT 0:00) Greenwich Mean Time",
				"(GMT +1:00) CET - Central European Time",
			},
		},
	}
}

func TestParseMetadataSchemaAndLookups(t *testing.T) {
	if ParseMetadataSchema(nil) != nil {
		t.Fatal("expected nil schema for nil response")
	}

	s := ParseMetadataSchema(sampleMetadataResponse())
	if s == nil {
		t.Fatal("expected non-nil parsed schema")
	}
	if fam, ok := s.HasProductFamily("big-ip"); !ok || fam != "BIG-IP" {
		t.Fatalf("expected BIG-IP family, got %q (%v)", fam, ok)
	}
	if _, ok := s.HasProductFamily("BIG-IQ"); ok {
		t.Fatal("BIG-IQ must not match as a productFamily")
	}
	if prod, ok := s.HasProduct("BIG-IP", "f5os"); !ok || prod != "F5OS" {
		t.Fatalf("expected F5OS under BIG-IP, got %q (%v)", prod, ok)
	}
	if _, ok := s.HasProduct("BIG-IP", "BIG-IP Z100"); ok {
		t.Fatal("BIG-IP Z100 must not be valid in schema")
	}
	if ver, ok := s.HasVersion("BIG-IP", "F5OS", "1.8.2"); !ok || ver != "1.8.2" {
		t.Fatalf("expected F5OS 1.8.2, got %q (%v)", ver, ok)
	}
	if _, ok := s.HasVersion("BIG-IP", "F5OS", "1.8.2-28311"); ok {
		t.Fatal("build-suffixed version should not match schema")
	}
	if _, ok := s.HasContactMethod("Web"); ok {
		t.Fatal("Web should not match schema contact methods")
	}
}

func TestMatchSystemTimeZoneAndValidatePayload(t *testing.T) {
	s := ParseMetadataSchema(sampleMetadataResponse())

	est := time.FixedZone("EST", -5*3600)
	got := s.MatchSystemTimeZone(time.Date(2026, 12, 1, 12, 0, 0, 0, est))
	if got != "(GMT -5:00) EST - Eastern Standard Time" {
		t.Fatalf("unexpected EST match: %q", got)
	}

	gmt := time.FixedZone("GMT", 0)
	if gotGMT := s.MatchSystemTimeZone(time.Date(2026, 12, 1, 12, 0, 0, 0, gmt)); gotGMT != "(GMT 0:00) Greenwich Mean Time" {
		t.Fatalf("unexpected GMT match: %q", gotGMT)
	}

	unknown := time.FixedZone("XYZ", 9*3600+1800)
	if gotUnk := s.MatchSystemTimeZone(time.Date(2026, 12, 1, 12, 0, 0, 0, unknown)); gotUnk != "" {
		t.Fatalf("expected empty string for unlisted timezone offset, got %q", gotUnk)
	}

	errs := s.ValidatePayload(map[string]interface{}{
		"productFamily":          "BIG-IP",
		"product":                "BIG-IP Z100",
		"version":                "17.5.1",
		"priority":               PriorityGeneralAssistance,
		"reasonForContact":       "Software Bug",
		"preferredContactMethod": "Web",
		"timezone":               "(GMT -05:00) EST",
	})
	if len(errs) != 4 {
		t.Fatalf("expected 4 schema validation errors, got %d: %v", len(errs), errs)
	}

	okErrs := s.ValidatePayload(map[string]interface{}{
		"productFamily":          "BIG-IP",
		"product":                "F5OS",
		"version":                "1.8.2",
		"priority":               PriorityGeneralAssistance,
		"reasonForContact":       "General Problem",
		"preferredContactMethod": "Email",
		"timezone":               "(GMT -5:00) EST - Eastern Standard Time",
	})
	if len(okErrs) != 0 {
		t.Fatalf("expected 0 errors for valid payload, got: %v", okErrs)
	}
}
