package migrations

import "embed"

// FS embeds all ordered PostgreSQL SQL migration files.
//
//go:embed *.sql
var FS embed.FS
