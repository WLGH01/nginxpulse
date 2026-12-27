//go:build !linux

package ingest

import "os"

func logFileID(os.FileInfo) string { return "" }
