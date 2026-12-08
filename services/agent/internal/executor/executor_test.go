package executor

import "testing"

func TestRedactSecretsMasksShortLiteralValues(t *testing.T) {
	if got := RedactSecrets("token=x", "x"); got != "token=[REDACTED]" {
		t.Fatalf("RedactSecrets() = %q, want literal value redacted", got)
	}
}
