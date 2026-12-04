package trivy

import "time"

const skipJars = "**/*.jar,**/*.war,**/*.ear,**/*.par"

// VulnArgs is the vulnerability scan argv, without the trivy binary.
func VulnArgs(id, timeout, cacheDir, dataDir string, javaAvailable bool) []string {
	return imageArgs("json", id, timeout, cacheDir, dataDir, true, javaAvailable, id+".json")
}

// SBOMArgs is the CycloneDX inventory argv. It has no --scanners flag.
func SBOMArgs(id, timeout, cacheDir, dataDir string, javaAvailable bool) []string {
	return imageArgs("cyclonedx", id, timeout, cacheDir, dataDir, false, javaAvailable, id+".cdx.json")
}

// DownloadDBArgs downloads only the vulnerability database.
func DownloadDBArgs(cacheDir string) []string {
	return []string{
		"image", "--download-db-only",
		"--cache-dir", dirOr(cacheDir, "/cache"),
		"--skip-java-db-update",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "10m",
		"--no-progress",
	}
}

// DownloadJavaDBArgs downloads only the Java database.
func DownloadJavaDBArgs(cacheDir string) []string {
	return []string{
		"image", "--download-java-db-only",
		"--cache-dir", dirOr(cacheDir, "/cache"),
		"--skip-db-update",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "10m",
		"--no-progress",
	}
}

// CleanArgs clears the scan layer cache.
func CleanArgs(cacheDir string) []string {
	return []string{"clean", "--scan-cache", "--cache-dir", dirOr(cacheDir, "/cache")}
}

func dirOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// FormatTimeout renders a duration the way the flag table writes it.
func FormatTimeout(d time.Duration) string {
	if d > 0 && d%(time.Minute) == 0 && d < 24*time.Hour {
		return itoa(int(d/time.Minute)) + "m"
	}
	if d > 0 && d%(time.Second) == 0 {
		return itoa(int(d/time.Second)) + "s"
	}
	return d.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func imageArgs(format, id, timeout, cacheDir, dataDir string, vuln, javaAvailable bool, file string) []string {
	args := []string{"image", "--format", format, "--cache-dir", dirOr(cacheDir, "/cache"), "--image-src", "docker"}
	if vuln {
		args = append(args, "--scanners", "vuln")
	}
	args = append(args,
		"--skip-db-update", "--skip-java-db-update",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", timeout,
		"--parallel", "2",
		"--no-progress",
		"--output", dirOr(dataDir, "/data")+"/tmp/"+file,
	)
	if !javaAvailable {
		args = append(args, "--skip-files", skipJars)
	}
	args = append(args, id)
	return args
}
