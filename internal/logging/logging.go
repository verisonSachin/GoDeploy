package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

const RedactedPlaceholder = "[REDACTED]"

var sensitiveKeywords = []string{
	"password",
	"secret",
	"token",
	"key",
	"authorization",
	"credential",
	"private",
	"dsn",
}

// New constructs a structured slog.Logger configured with the requested level and format.
func New(level, format string, out io.Writer) (*slog.Logger, error) {
	if out == nil {
		out = os.Stdout
	}

	lvl, err := parseLevel(level)
	if err != nil {
		return nil, err
	}

	opts := &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if IsSensitiveKey(a.Key) {
				return slog.String(a.Key, RedactedPlaceholder)
			}
			return a
		},
	}

	var handler slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		handler = slog.NewJSONHandler(out, opts)
	case "text":
		handler = slog.NewTextHandler(out, opts)
	default:
		return nil, fmt.Errorf("unsupported log format %q", format)
	}

	return slog.New(handler), nil
}

// IsSensitiveKey reports whether a log attribute or parameter key may contain secret material.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, kw := range sensitiveKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// RedactMap returns a shallow copy of params with sensitive keys masked for audit and log persistence.
func RedactMap(params map[string]any) map[string]any {
	if params == nil {
		return nil
	}
	redacted := make(map[string]any, len(params))
	for k, v := range params {
		if IsSensitiveKey(k) {
			redacted[k] = RedactedPlaceholder
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			redacted[k] = RedactMap(nested)
			continue
		}
		redacted[k] = v
	}
	return redacted
}

func parseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unsupported log level %q", level)
	}
}
