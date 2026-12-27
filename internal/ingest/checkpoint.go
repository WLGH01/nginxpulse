package ingest

import (
	"database/sql"
	"strconv"
	"time"
)

// Keep the numeric offset compatible with earlier releases. File identity
// distinguishes a rotated log that has already grown past the old offset.
type tailCheckpoint struct {
	path   string
	fileID string
	offset int64
}

func (cp tailCheckpoint) save(tx *sql.Tx) error {
	now := time.Now().Unix()
	_, err := tx.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?),(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
		WHERE settings.value<>excluded.value`,
		"tail_offset:"+cp.path, strconv.FormatInt(cp.offset, 10), now,
		"tail_file:"+cp.path, cp.fileID, now)
	return err
}

func readCheckpoint(db *sql.DB, path string) (tailCheckpoint, error) {
	cp := tailCheckpoint{path: path}
	// Checkpoints are maintained in the ingest transaction, outside settingsCache.
	err := db.QueryRow(`SELECT value, COALESCE((SELECT value FROM settings WHERE key=?),'')
		FROM settings WHERE key=?`, "tail_file:"+path, "tail_offset:"+path).Scan(&cp.offset, &cp.fileID)
	return cp, err
}
