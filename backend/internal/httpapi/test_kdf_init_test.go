package httpapi

import (
	"suar/internal/auth"
	"suar/internal/backup"
)

func init() {
	auth.EnableFastTestKDF()
	backup.EnableFastTestKDF()
}
