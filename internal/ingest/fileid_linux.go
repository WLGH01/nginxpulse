package ingest

import (
	"fmt"
	"os"
	"syscall"
)

func logFileID(info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}
