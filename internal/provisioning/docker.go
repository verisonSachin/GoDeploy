package provisioning

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const (
	defaultDockerLogMaxSize = "10m"
	defaultDockerLogMaxFile = "3"
)

var (
	dockerLogSizeRegexp = regexp.MustCompile(`^[1-9][0-9]*[kmgKMG]?$`)
	dockerLogFileRegexp = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// DockerResourceItem represents an inspectable Docker container, image, or volume for cleanup previewing.
type DockerResourceItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	InUse     bool   `json:"in_use"`
}

type dockerDaemonConfig struct {
	LogDriver string            `json:"log-driver"`
	LogOpts   map[string]string `json:"log-opts"`
}

// RenderDockerDaemonConfig generates a validated /etc/docker/daemon.json payload configuring
// json-file container log rotation.
func RenderDockerDaemonConfig(maxSize, maxFile string) ([]byte, error) {
	sizeVal := strings.TrimSpace(maxSize)
	if sizeVal == "" {
		sizeVal = defaultDockerLogMaxSize
	}
	if !dockerLogSizeRegexp.MatchString(sizeVal) {
		return nil, fmt.Errorf("invalid docker log max-size %q", maxSize)
	}

	fileVal := strings.TrimSpace(maxFile)
	if fileVal == "" {
		fileVal = defaultDockerLogMaxFile
	}
	if !dockerLogFileRegexp.MatchString(fileVal) {
		return nil, fmt.Errorf("invalid docker log max-file %q", maxFile)
	}

	cfg := dockerDaemonConfig{
		LogDriver: "json-file",
		LogOpts: map[string]string{
			"max-size": strings.ToLower(sizeVal),
			"max-file": fileVal,
		},
	}

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal docker daemon config: %w", err)
	}
	return append(out, '\n'), nil
}

// BuildDockerCleanupPreview computes reclaimable unused Docker resources without deleting anything.
func BuildDockerCleanupPreview(containers, images, volumes []DockerResourceItem) contracts.DockerCleanupPreview {
	preview := contracts.DockerCleanupPreview{
		UnusedContainers: make([]string, 0),
		UnusedImages:     make([]string, 0),
		UnusedVolumes:    make([]string, 0),
		Warning:          "Preview only: no Docker resources have been removed. Confirm before pruning, and never prune volumes holding persistent SQLite or application data without a verified backup.",
	}

	for _, c := range containers {
		if c.InUse {
			continue
		}
		preview.UnusedContainers = append(preview.UnusedContainers, resourceLabel(c))
		if c.SizeBytes > 0 {
			preview.ReclaimableBytes += c.SizeBytes
		}
	}
	for _, img := range images {
		if img.InUse {
			continue
		}
		preview.UnusedImages = append(preview.UnusedImages, resourceLabel(img))
		if img.SizeBytes > 0 {
			preview.ReclaimableBytes += img.SizeBytes
		}
	}
	for _, vol := range volumes {
		if vol.InUse {
			continue
		}
		preview.UnusedVolumes = append(preview.UnusedVolumes, resourceLabel(vol))
		if vol.SizeBytes > 0 {
			preview.ReclaimableBytes += vol.SizeBytes
		}
	}

	return preview
}

func resourceLabel(item DockerResourceItem) string {
	if strings.TrimSpace(item.Name) != "" {
		return item.Name
	}
	return item.ID
}
