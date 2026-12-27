package ingest

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"nginx-pulse/internal/geoip"
)

// MultiTailer tails multiple Nginx JSON log files with logrotate & hot-reload support.
type MultiTailer struct {
	pipeline *Pipeline
	geo      *geoip.Resolver

	mu      sync.Mutex
	workers sync.WaitGroup
	cancel  context.CancelFunc
	paths   []string
	// A reload can occur while records are queued but not yet committed.
	// Only the current worker for a path updates its position.
	positions map[string]*tailPosition
}

type tailPosition struct {
	info   os.FileInfo
	offset int64
}

func NewMultiTailer(pipeline *Pipeline, geo *geoip.Resolver) *MultiTailer {
	return &MultiTailer{
		pipeline:  pipeline,
		geo:       geo,
		positions: make(map[string]*tailPosition),
	}
}

func (m *MultiTailer) Reload(parentCtx context.Context, paths []string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cancel != nil {
		m.cancel()
		m.workers.Wait()
		m.cancel = nil
	}

	cleaned := make([]string, 0, len(paths))
	seen := make(map[string]bool)
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			cleaned = append(cleaned, p)
		}
	}
	m.paths = cleaned
	if len(cleaned) == 0 || parentCtx.Err() != nil {
		return
	}

	ctx, cancel := context.WithCancel(parentCtx)
	m.cancel = cancel

	for _, p := range cleaned {
		pos := m.positions[p]
		if pos == nil {
			pos = &tailPosition{}
			m.positions[p] = pos
		}
		m.workers.Add(1)
		go func() {
			defer m.workers.Done()
			m.tailFile(ctx, p, pos)
		}()
	}
}

func (m *MultiTailer) Paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.paths))
	copy(out, m.paths)
	return out
}

func (m *MultiTailer) tailFile(ctx context.Context, path string, pos *tailPosition) {
	log.Printf("[tailer] watching %s", path)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		err = m.follow(ctx, file, path, pos, ticker.C)
		file.Close()
		if err != nil && ctx.Err() == nil {
			log.Printf("[tailer] %s: %v", path, err)
		}
	}
}

func (m *MultiTailer) follow(ctx context.Context, file *os.File, path string, pos *tailPosition, ticks <-chan time.Time) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	id := logFileID(info)
	var offset int64
	discard := false
	if pos.info != nil {
		if os.SameFile(pos.info, info) && pos.offset <= info.Size() {
			offset = pos.offset
		}
	} else {
		cp, err := readCheckpoint(m.pipeline.store.DB, path)
		switch err {
		case nil:
			if (cp.fileID == "" || cp.fileID == id) && cp.offset >= 0 && cp.offset <= info.Size() {
				offset = cp.offset
			}
		case sql.ErrNoRows:
			// First install only. A known rotated or truncated log starts at zero.
			if info.Size() > 512*1024 {
				offset = info.Size() - 512*1024 - 1
				discard = true
			}
		default:
			return err
		}
	}
	if _, err = file.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	const maxLineBytes = 64 * 1024
	reader := bufio.NewReaderSize(file, 32*1024)
	var pending []byte
	for {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			// ReadSlice borrows the buffer for normal lines. Bound fragments
			// across both buffer boundaries and EOF until a newline arrives.
			part, err := reader.ReadSlice('\n')
			offset += int64(len(part))
			if len(pending)+len(part) > maxLineBytes {
				discard = true
				pending = pending[:0]
			}
			if err != nil {
				if !discard {
					pending = append(pending, part...)
				}
				if err == bufio.ErrBufferFull {
					continue
				}
				if err != io.EOF {
					return err
				}
				break
			}

			if !discard {
				if len(pending) > 0 {
					part = append(pending, part...)
				}
				line := bytes.TrimSpace(part)
				if len(line) > 0 && line[0] == '{' {
					if record, parseErr := ParseLine(line, m.geo); parseErr == nil {
						record.checkpoint = tailCheckpoint{path: path, fileID: id, offset: offset}
						if !m.pipeline.Enqueue(ctx, record) {
							return ctx.Err()
						}
					}
				}
			}
			// Keep the queued position only in memory until the writer commits.
			*pos = tailPosition{info: info, offset: offset}
			pending = pending[:0]
			discard = false
		}

		current, err := os.Stat(path)
		if err == nil && (!os.SameFile(info, current) || current.Size() < offset) {
			*pos = tailPosition{info: current}
			log.Printf("[tailer] rotated or truncated: %s", path)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks:
		}
	}
}
