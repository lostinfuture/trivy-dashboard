package supervisor

import (
	"encoding/json"
	"errors"

	"trivy-dashboard/internal/trivy"
)

// SelfTestOK checks the production parser output for the CI self-test.
func SelfTestOK(rep *trivy.Report, sbom []byte) error {
	if rep == nil || rep.SchemaVersion != 2 {
		return errors.New("unsupported report schema")
	}
	if rep.OSFamily != "alpine" {
		return errors.New("os family")
	}
	var doc map[string]any
	if err := json.Unmarshal(sbom, &doc); err != nil {
		return err
	}
	if doc["bomFormat"] != "CycloneDX" {
		return errors.New("sbom")
	}
	return nil
}
