package httpapi

import (
	"testing"

	"suar/internal/auth"
	"suar/internal/backup"
)

func init() {
	testing.Init()
	auth.EnableFastTestKDF()
	backup.EnableFastTestKDF()
}
