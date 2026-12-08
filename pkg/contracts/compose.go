package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func GenerateComposeConfig(payload ApplicationDeployPayload) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := ValidatePayload(OpApplicationDeploy, raw); err != nil {
		return nil, err
	}
	restartPolicy := payload.RestartPolicy
	if restartPolicy == "" {
		restartPolicy = "unless-stopped"
	}
	var b strings.Builder
	b.WriteString("services:\n  app:\n")
	fmt.Fprintf(&b, "    image: %s\n", yamlQuote(payload.ImageRef))
	fmt.Fprintf(&b, "    container_name: %s\n", yamlQuote(ComposeProjectName(payload.ApplicationID)+"-app"))
	fmt.Fprintf(&b, "    restart: %s\n", yamlQuote(restartPolicy))
	fmt.Fprintf(&b, "    ports:\n      - %s\n", yamlQuote(fmt.Sprintf("127.0.0.1:%d:%d", payload.ContainerPort, payload.ContainerPort)))
	if len(payload.StoragePaths) > 0 {
		b.WriteString("    volumes:\n")
		for _, storagePath := range payload.StoragePaths {
			fmt.Fprintf(&b, "      - type: bind\n        source: %s\n        target: %s\n        bind:\n          create_host_path: true\n",
				yamlQuote(storagePath), yamlQuote(storagePath))
		}
	}
	if len(payload.Env) > 0 {
		keys := make([]string, 0, len(payload.Env))
		for key := range payload.Env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		b.WriteString("    environment:\n")
		for _, key := range keys {
			value := strings.ReplaceAll(payload.Env[key], "$", "$$")
			fmt.Fprintf(&b, "      %s: %s\n", key, yamlQuote(value))
		}
	}
	if payload.CPULimit != "" || payload.MemoryLimit != "" {
		b.WriteString("    deploy:\n      resources:\n        limits:\n")
		if payload.CPULimit != "" {
			fmt.Fprintf(&b, "          cpus: %s\n", yamlQuote(payload.CPULimit))
		}
		if payload.MemoryLimit != "" {
			fmt.Fprintf(&b, "          memory: %s\n", yamlQuote(payload.MemoryLimit))
		}
	}
	return []byte(b.String()), nil
}

func ComposeProjectName(applicationID string) string {
	sum := sha256.Sum256([]byte(applicationID))
	prefix := strings.ToLower(applicationID)
	prefix = strings.NewReplacer(".", "-", "_", "-").Replace(prefix)
	if len(prefix) > 32 {
		prefix = prefix[:32]
	}
	return "godeploy-" + prefix + "-" + hex.EncodeToString(sum[:8])
}

func yamlQuote(value string) string {
	return strconv.Quote(value)
}
