package provisioning

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// ManagedConfigDir is the dedicated directory where GoDeploy writes validated Nginx vhost configs.
const ManagedConfigDir = "/etc/nginx/godeploy-managed"

const defaultClientMaxBodyMB = 10

var validDomainRegexp = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// ValidateDomain strictly validates a DNS domain name and rejects CRLF, whitespace, or template/config injection.
func ValidateDomain(domain string) error {
	if domain == "" {
		return errors.New("domain is required")
	}
	if len(domain) > 253 {
		return fmt.Errorf("domain exceeds maximum length 253")
	}
	if strings.ContainsAny(domain, "\r\n\t {};$`\"'\\#/*?") {
		return fmt.Errorf("domain %q contains disallowed characters", domain)
	}
	for i := 0; i < len(domain); i++ {
		if domain[i] <= 0x20 || domain[i] == 0x7f {
			return fmt.Errorf("domain %q contains control or whitespace characters", domain)
		}
	}
	if !validDomainRegexp.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	return nil
}

// ManagedSiteConfigPath returns the managed Nginx config file path for a validated domain.
func ManagedSiteConfigPath(domain string) (string, error) {
	if err := ValidateDomain(domain); err != nil {
		return "", err
	}
	return filepath.ToSlash(filepath.Join(ManagedConfigDir, strings.ToLower(domain)+".conf")), nil
}

// RenderNginxSiteConfig renders a safe Nginx reverse-proxy virtual host configuration
// strictly proxying to http://127.0.0.1:<upstream_port>.
func RenderNginxSiteConfig(payload contracts.NginxConfigureSitePayload) (string, error) {
	if err := ValidateDomain(payload.Domain); err != nil {
		return "", err
	}
	if payload.UpstreamPort < 1 || payload.UpstreamPort > 65535 {
		return "", fmt.Errorf("upstream_port must be between 1 and 65535, got %d", payload.UpstreamPort)
	}
	if payload.ClientMaxBodyMB < 0 || payload.ClientMaxBodyMB > 10240 {
		return "", fmt.Errorf("client_max_body_mb must be between 0 and 10240, got %d", payload.ClientMaxBodyMB)
	}

	maxBodyMB := payload.ClientMaxBodyMB
	if maxBodyMB == 0 {
		maxBodyMB = defaultClientMaxBodyMB
	}

	domain := strings.ToLower(payload.Domain)
	upstream := fmt.Sprintf("http://127.0.0.1:%d", payload.UpstreamPort)

	var b strings.Builder
	b.WriteString("# Managed by GoDeploy. Do not edit manually.\n")
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	fmt.Fprintf(&b, "    server_name %s;\n\n", domain)
	b.WriteString("    location /.well-known/acme-challenge/ {\n")
	b.WriteString("        root /var/www/certbot;\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("    }\n\n")

	if !payload.EnableHTTPS {
		fmt.Fprintf(&b, "    client_max_body_size %dm;\n\n", maxBodyMB)
		writeProxyLocation(&b, upstream)
		b.WriteString("}\n")
		return b.String(), nil
	}

	b.WriteString("    location / {\n")
	b.WriteString("        return 301 https://$host$request_uri;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n\n")

	b.WriteString("server {\n")
	b.WriteString("    listen 443 ssl http2;\n")
	b.WriteString("    listen [::]:443 ssl http2;\n")
	fmt.Fprintf(&b, "    server_name %s;\n\n", domain)
	fmt.Fprintf(&b, "    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;\n", domain)
	fmt.Fprintf(&b, "    ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;\n", domain)
	b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
	b.WriteString("    ssl_prefer_server_ciphers off;\n\n")
	fmt.Fprintf(&b, "    client_max_body_size %dm;\n\n", maxBodyMB)
	b.WriteString("    location /.well-known/acme-challenge/ {\n")
	b.WriteString("        root /var/www/certbot;\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("    }\n\n")
	writeProxyLocation(&b, upstream)
	b.WriteString("}\n")

	return b.String(), nil
}

func writeProxyLocation(b *strings.Builder, upstream string) {
	b.WriteString("    location / {\n")
	fmt.Fprintf(b, "        proxy_pass %s;\n", upstream)
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Host $host;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Port $server_port;\n")
	b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
	b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
	b.WriteString("    }\n")
}
