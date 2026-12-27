package ingest

import (
	"context"
	"log"
	"net"
	"strings"
	"time"

	"nginx-pulse/internal/db"
)

func isJunkHost(h string, status int) bool {
	if status == 444 {
		return true
	}
	if h == "" || h == "_" || h == "unknown" || h == "localhost" {
		return true
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if strings.HasSuffix(h, ".invalid") || strings.HasSuffix(h, ".local") || !strings.Contains(h, ".") {
		return true
	}
	return false
}

const (
	QueueCapacity = 2048
	BatchMaxSize  = 200
	FlushInterval = 2 * time.Second
)

type Pipeline struct {
	store *db.Store
	ch    chan *ParsedLog
}

func NewPipeline(store *db.Store) *Pipeline {
	return &Pipeline{
		store: store,
		ch:    make(chan *ParsedLog, QueueCapacity),
	}
}

// Enqueue slows file readers when the writer is busy. False means the
// caller must leave its checkpoint before this record.
func (p *Pipeline) Enqueue(ctx context.Context, item *ParsedLog) bool {
	select {
	case p.ch <- item:
		return true
	case <-ctx.Done():
		return false
	}
}

func (p *Pipeline) Run(ctx context.Context) {
	ticker := time.NewTicker(FlushInterval)
	defer ticker.Stop()

	batch := make([]*ParsedLog, 0, BatchMaxSize)
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		// Keep the failed batch at the head of the queue. Backpressure bounds
		// memory and prevents a later checkpoint from skipping these records.
		for delay := 250 * time.Millisecond; ; delay = min(2*delay, 5*time.Second) {
			err := p.FlushBatch(batch)
			if err == nil {
				break
			}
			log.Printf("[ingest] batch of %d not committed: %v", len(batch), err)
			select {
			case <-ctx.Done():
				return false
			case <-time.After(delay):
			}
		}
		clear(batch)
		batch = batch[:0]
		return true
	}

	for {
		select {
		case <-ctx.Done():
			// Drain remaining queued items before final flush
			for {
				select {
				case item := <-p.ch:
					batch = append(batch, item)
					if len(batch) >= BatchMaxSize && !flush() {
						return
					}
				default:
					flush()
					return
				}
			}
		case item := <-p.ch:
			batch = append(batch, item)
			if len(batch) >= BatchMaxSize && !flush() {
				return
			}
		case <-ticker.C:
			if !flush() {
				return
			}
		}
	}
}

type bucketHostKey struct {
	bucket int64
	host   string
}

type aggBucketVal struct {
	pv          int64
	uv          int64
	bytesSent   int64
	reqLen      int64
	s2, s3      int64
	s4, s5      int64
	reqTimeSum  float64
	reqTimeMax  float64
	upTimeSum   float64
	upCnt       int64
	l1, l2      int64
	l3, l4      int64
	streamPV    int64
	shortPV     int64
	shortReqSum float64
}

type domainSeenVal struct {
	firstSeen int64
	lastSeen  int64
}

type geoKey struct {
	bucket   int64
	host     string
	country  string
	province string
	city     string
	isp      string
}

type geoVal struct {
	pv        int64
	bytesSent int64
}

type ipAggKey struct {
	bucket int64
	host   string
	realIP string
}

type ipAggVal struct {
	country   string
	province  string
	city      string
	isp       string
	pv        int64
	bytesSent int64
	err4      int64
	err5      int64
	susp      int64
}

type uriAggKey struct {
	bucket int64
	host   string
	uri    string
}

type uriAggVal struct {
	pv         int64
	bytesSent  int64
	errCnt     int64
	reqTimeSum float64
	reqTimeMax float64
}

type statusAggKey struct {
	bucket int64
	host   string
	status int
}

type clientAggKey struct {
	bucket     int64
	host       string
	os         string
	browser    string
	deviceType string
	isBot      int
	botName    string
}

type refAggKey struct {
	bucket      int64
	host        string
	refererHost string
}

func (p *Pipeline) FlushBatch(batch []*ParsedLog) error {
	if len(batch) == 0 {
		return nil
	}

	// Pre-aggregate in memory to collapse duplicate keys within the batch
	domainsMap := make(map[string]*domainSeenVal, 16)
	minMap := make(map[bucketHostKey]*aggBucketVal, 16)
	hourMap := make(map[bucketHostKey]*aggBucketVal, 16)
	geoMap := make(map[geoKey]*geoVal, 32)
	ipMap := make(map[ipAggKey]*ipAggVal, 32)
	minVisitors := make(map[ipAggKey]struct{}, 32)
	checkpoints := make(map[string]tailCheckpoint)
	uriMap := make(map[uriAggKey]*uriAggVal, 64)
	statusMap := make(map[statusAggKey]int64, 16)
	clientMap := make(map[clientAggKey]int64, 32)
	refMap := make(map[refAggKey]int64, 16)

	addBucket := func(m map[bucketHostKey]*aggBucketVal, k bucketHostKey, r *ParsedLog, s2, s3, s4, s5, upCnt, l1, l2, l3, l4, shortPV int64, upSum, shortReqSum float64) {
		v := m[k]
		if v == nil {
			v = &aggBucketVal{}
			m[k] = v
		}
		v.pv++
		v.bytesSent += r.BytesSent
		v.reqLen += r.RequestLength
		v.s2 += s2
		v.s3 += s3
		v.s4 += s4
		v.s5 += s5
		v.reqTimeSum += r.RequestTime
		if r.RequestTime > v.reqTimeMax {
			v.reqTimeMax = r.RequestTime
		}
		v.upTimeSum += upSum
		v.upCnt += upCnt
		v.l1 += l1
		v.l2 += l2
		v.l3 += l3
		v.l4 += l4
		v.streamPV += int64(r.IsStream)
		v.shortPV += shortPV
		v.shortReqSum += shortReqSum
	}

	for _, r := range batch {
		if r.checkpoint.path != "" {
			// Keep the last queued offset, not the largest (log rotation).
			checkpoints[r.checkpoint.path] = r.checkpoint
		}
		if !isJunkHost(r.Host, r.Status) {
			dv := domainsMap[r.Host]
			if dv == nil {
				domainsMap[r.Host] = &domainSeenVal{firstSeen: r.Ts, lastSeen: r.Ts}
			} else {
				if r.Ts < dv.firstSeen {
					dv.firstSeen = r.Ts
				}
				if r.Ts > dv.lastSeen {
					dv.lastSeen = r.Ts
				}
			}
		}

		minBucket := r.Ts - (r.Ts % 60)
		hourBucket := r.Ts - (r.Ts % 3600)
		minVisitors[ipAggKey{minBucket, r.Host, r.RealIP}] = struct{}{}

		var s2, s3, s4, s5 int64
		switch {
		case r.Status >= 200 && r.Status < 300:
			s2 = 1
		case r.Status >= 300 && r.Status < 400:
			s3 = 1
		case r.Status >= 400 && r.Status < 500:
			s4 = 1
		case r.Status >= 500:
			s5 = 1
		}

		var upSum float64
		var upCnt int64
		if r.UpstreamTime >= 0 && r.IsStream == 0 {
			upSum = r.UpstreamTime
			upCnt = 1
		}

		var l1, l2, l3, l4, shortPV int64
		var shortReqSum float64
		if r.IsStream == 0 {
			shortPV = 1
			shortReqSum = r.RequestTime
			switch {
			case r.RequestTime < 0.1:
				l1 = 1
			case r.RequestTime < 0.5:
				l2 = 1
			case r.RequestTime < 1.0:
				l3 = 1
			default:
				l4 = 1
			}
		}

		addBucket(minMap, bucketHostKey{bucket: minBucket, host: r.Host}, r, s2, s3, s4, s5, upCnt, l1, l2, l3, l4, shortPV, upSum, shortReqSum)
		addBucket(hourMap, bucketHostKey{bucket: hourBucket, host: r.Host}, r, s2, s3, s4, s5, upCnt, l1, l2, l3, l4, shortPV, upSum, shortReqSum)

		gk := geoKey{bucket: hourBucket, host: r.Host, country: r.Country, province: r.Province, city: r.City, isp: r.ISP}
		gv := geoMap[gk]
		if gv == nil {
			gv = &geoVal{}
			geoMap[gk] = gv
		}
		gv.pv++
		gv.bytesSent += r.BytesSent

		var susp int64
		if r.Status == 403 || r.Status == 404 || r.Status == 499 || r.Status >= 500 {
			susp = 1
		}
		ik := ipAggKey{bucket: hourBucket, host: r.Host, realIP: r.RealIP}
		iv := ipMap[ik]
		if iv == nil {
			iv = &ipAggVal{country: r.Country, province: r.Province, city: r.City, isp: r.ISP}
			ipMap[ik] = iv
		}
		iv.pv++
		iv.bytesSent += r.BytesSent
		iv.err4 += s4
		iv.err5 += s5
		iv.susp += susp

		var errCnt int64
		if r.Status >= 400 {
			errCnt = 1
		}
		uk := uriAggKey{bucket: hourBucket, host: r.Host, uri: r.URI}
		uv := uriMap[uk]
		if uv == nil {
			uv = &uriAggVal{}
			uriMap[uk] = uv
		}
		uv.pv++
		uv.bytesSent += r.BytesSent
		uv.errCnt += errCnt
		uv.reqTimeSum += r.RequestTime
		if r.RequestTime > uv.reqTimeMax {
			uv.reqTimeMax = r.RequestTime
		}

		statusMap[statusAggKey{bucket: hourBucket, host: r.Host, status: r.Status}]++
		clientMap[clientAggKey{bucket: hourBucket, host: r.Host, os: r.OS, browser: r.Browser, deviceType: r.DeviceType, isBot: r.IsBot, botName: r.BotName}]++
		refMap[refAggKey{bucket: hourBucket, host: r.Host, refererHost: r.RefererHost}]++
	}

	tx, err := p.store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, cp := range checkpoints {
		if err := cp.save(tx); err != nil {
			return err
		}
	}

	// Probe each distinct visitor once per batch against the existing indexes
	// before inserting details. Late arrivals, restarts and retries share the
	// same committed history, without keeping hour-sized IP sets in memory.
	newMinute, err := tx.Prepare(`SELECT NOT EXISTS (
		SELECT 1 FROM access_logs WHERE real_ip=? AND ts>=? AND ts<? AND host=?)`)
	if err != nil {
		return err
	}
	defer newMinute.Close()
	for k := range minVisitors {
		var inc int64
		if err := newMinute.QueryRow(k.realIP, k.bucket, k.bucket+60, k.host).Scan(&inc); err != nil {
			return err
		}
		minMap[bucketHostKey{k.bucket, k.host}].uv += inc
	}
	newHour, err := tx.Prepare(`SELECT NOT EXISTS (
		SELECT 1 FROM agg_ip_hour WHERE bucket=? AND host=? AND real_ip=?)`)
	if err != nil {
		return err
	}
	defer newHour.Close()
	for k := range ipMap {
		var inc int64
		if err := newHour.QueryRow(k.bucket, k.host, k.realIP).Scan(&inc); err != nil {
			return err
		}
		hourMap[bucketHostKey{k.bucket, k.host}].uv += inc
	}

	stmtLog, err := tx.Prepare(`INSERT INTO access_logs(
		ts, host, real_ip, proxy_chain, country, province, city, isp,
		method, uri, status, bytes_sent, request_length, request_time, upstream_time, upstream_addr,
		protocol, referer_host, referer, os, browser, device_type, is_bot, bot_name, is_stream, user_agent
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmtLog.Close()

	for _, r := range batch {
		if _, err = stmtLog.Exec(
			r.Ts, r.Host, r.RealIP, r.ProxyChain, r.Country, r.Province, r.City, r.ISP,
			r.Method, r.URI, r.Status, r.BytesSent, r.RequestLength, r.RequestTime, r.UpstreamTime, r.UpstreamAddr,
			r.Protocol, r.RefererHost, r.Referer, r.OS, r.Browser, r.DeviceType, r.IsBot, r.BotName, r.IsStream, r.UserAgent,
		); err != nil {
			return err
		}
	}

	if len(domainsMap) > 0 {
		stmtDomain, sErr := tx.Prepare(`INSERT INTO domains(host, auto_discovered, source, first_seen_at, last_seen_at)
			VALUES(?, 1, 'auto', ?, ?)
			ON CONFLICT(host) DO UPDATE SET last_seen_at = MAX(domains.last_seen_at, excluded.last_seen_at)`)
		if sErr != nil {
			err = sErr
			return err
		}
		defer stmtDomain.Close()
		for host, dv := range domainsMap {
			if _, err = stmtDomain.Exec(host, dv.firstSeen, dv.lastSeen); err != nil {
				return err
			}
		}
	}

	stmtAggMin, err := tx.Prepare(`INSERT INTO agg_minute(
		bucket, host, pv, uv, bytes_sent, request_length,
		s_2xx, s_3xx, s_4xx, s_5xx, req_time_sum, req_time_max, up_time_sum, up_count,
		lat_lt100, lat_100_500, lat_500_1000, lat_gt1000, stream_pv, short_pv, short_req_sum
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(bucket, host) DO UPDATE SET
		pv = pv + excluded.pv,
		uv = uv + excluded.uv,
		bytes_sent = bytes_sent + excluded.bytes_sent,
		request_length = request_length + excluded.request_length,
		s_2xx = s_2xx + excluded.s_2xx,
		s_3xx = s_3xx + excluded.s_3xx,
		s_4xx = s_4xx + excluded.s_4xx,
		s_5xx = s_5xx + excluded.s_5xx,
		req_time_sum = req_time_sum + excluded.req_time_sum,
		req_time_max = MAX(req_time_max, excluded.req_time_max),
		up_time_sum = up_time_sum + excluded.up_time_sum,
		up_count = up_count + excluded.up_count,
		lat_lt100 = lat_lt100 + excluded.lat_lt100,
		lat_100_500 = lat_100_500 + excluded.lat_100_500,
		lat_500_1000 = lat_500_1000 + excluded.lat_500_1000,
		lat_gt1000 = lat_gt1000 + excluded.lat_gt1000,
		stream_pv = stream_pv + excluded.stream_pv,
		short_pv = short_pv + excluded.short_pv,
		short_req_sum = short_req_sum + excluded.short_req_sum`)
	if err != nil {
		return err
	}
	defer stmtAggMin.Close()
	for k, v := range minMap {
		if _, err = stmtAggMin.Exec(
			k.bucket, k.host, v.pv, v.uv, v.bytesSent, v.reqLen,
			v.s2, v.s3, v.s4, v.s5, v.reqTimeSum, v.reqTimeMax, v.upTimeSum, v.upCnt,
			v.l1, v.l2, v.l3, v.l4, v.streamPV, v.shortPV, v.shortReqSum,
		); err != nil {
			return err
		}
	}

	stmtAggHour, err := tx.Prepare(`INSERT INTO agg_hour(
		bucket, host, pv, uv, bytes_sent, request_length,
		s_2xx, s_3xx, s_4xx, s_5xx, req_time_sum, req_time_max, up_time_sum, up_count,
		lat_lt100, lat_100_500, lat_500_1000, lat_gt1000, stream_pv, short_pv, short_req_sum
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(bucket, host) DO UPDATE SET
		pv = pv + excluded.pv,
		uv = uv + excluded.uv,
		bytes_sent = bytes_sent + excluded.bytes_sent,
		request_length = request_length + excluded.request_length,
		s_2xx = s_2xx + excluded.s_2xx,
		s_3xx = s_3xx + excluded.s_3xx,
		s_4xx = s_4xx + excluded.s_4xx,
		s_5xx = s_5xx + excluded.s_5xx,
		req_time_sum = req_time_sum + excluded.req_time_sum,
		req_time_max = MAX(req_time_max, excluded.req_time_max),
		up_time_sum = up_time_sum + excluded.up_time_sum,
		up_count = up_count + excluded.up_count,
		lat_lt100 = lat_lt100 + excluded.lat_lt100,
		lat_100_500 = lat_100_500 + excluded.lat_100_500,
		lat_500_1000 = lat_500_1000 + excluded.lat_500_1000,
		lat_gt1000 = lat_gt1000 + excluded.lat_gt1000,
		stream_pv = stream_pv + excluded.stream_pv,
		short_pv = short_pv + excluded.short_pv,
		short_req_sum = short_req_sum + excluded.short_req_sum`)
	if err != nil {
		return err
	}
	defer stmtAggHour.Close()
	for k, v := range hourMap {
		if _, err = stmtAggHour.Exec(
			k.bucket, k.host, v.pv, v.uv, v.bytesSent, v.reqLen,
			v.s2, v.s3, v.s4, v.s5, v.reqTimeSum, v.reqTimeMax, v.upTimeSum, v.upCnt,
			v.l1, v.l2, v.l3, v.l4, v.streamPV, v.shortPV, v.shortReqSum,
		); err != nil {
			return err
		}
	}

	stmtGeo, err := tx.Prepare(`INSERT INTO agg_geo_hour(bucket, host, country, province, city, isp, pv, bytes_sent)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket, host, country, province, city, isp) DO UPDATE SET
			pv = pv + excluded.pv, bytes_sent = bytes_sent + excluded.bytes_sent`)
	if err != nil {
		return err
	}
	defer stmtGeo.Close()
	for k, v := range geoMap {
		if _, err = stmtGeo.Exec(k.bucket, k.host, k.country, k.province, k.city, k.isp, v.pv, v.bytesSent); err != nil {
			return err
		}
	}

	stmtIP, err := tx.Prepare(`INSERT INTO agg_ip_hour(bucket, host, real_ip, country, province, city, isp, pv, bytes_sent, err_4xx, err_5xx, suspicious)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket, host, real_ip) DO UPDATE SET
			pv = pv + excluded.pv,
			bytes_sent = bytes_sent + excluded.bytes_sent,
			err_4xx = err_4xx + excluded.err_4xx,
			err_5xx = err_5xx + excluded.err_5xx,
			suspicious = suspicious + excluded.suspicious`)
	if err != nil {
		return err
	}
	defer stmtIP.Close()
	for k, v := range ipMap {
		if _, err = stmtIP.Exec(k.bucket, k.host, k.realIP, v.country, v.province, v.city, v.isp, v.pv, v.bytesSent, v.err4, v.err5, v.susp); err != nil {
			return err
		}
	}

	stmtURI, err := tx.Prepare(`INSERT INTO agg_uri_hour(bucket, host, uri, pv, bytes_sent, err_count, req_time_sum, req_time_max)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket, host, uri) DO UPDATE SET
			pv = pv + excluded.pv,
			bytes_sent = bytes_sent + excluded.bytes_sent,
			err_count = err_count + excluded.err_count,
			req_time_sum = req_time_sum + excluded.req_time_sum,
			req_time_max = MAX(req_time_max, excluded.req_time_max)`)
	if err != nil {
		return err
	}
	defer stmtURI.Close()
	for k, v := range uriMap {
		if _, err = stmtURI.Exec(k.bucket, k.host, k.uri, v.pv, v.bytesSent, v.errCnt, v.reqTimeSum, v.reqTimeMax); err != nil {
			return err
		}
	}

	stmtStatus, err := tx.Prepare(`INSERT INTO agg_status_hour(bucket, host, status, pv)
		VALUES(?,?,?,?)
		ON CONFLICT(bucket, host, status) DO UPDATE SET pv = pv + excluded.pv`)
	if err != nil {
		return err
	}
	defer stmtStatus.Close()
	for k, pv := range statusMap {
		if _, err = stmtStatus.Exec(k.bucket, k.host, k.status, pv); err != nil {
			return err
		}
	}

	stmtClient, err := tx.Prepare(`INSERT INTO agg_client_hour(bucket, host, os, browser, device_type, is_bot, bot_name, pv)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket, host, os, browser, device_type, is_bot, bot_name) DO UPDATE SET pv = pv + excluded.pv`)
	if err != nil {
		return err
	}
	defer stmtClient.Close()
	for k, pv := range clientMap {
		if _, err = stmtClient.Exec(k.bucket, k.host, k.os, k.browser, k.deviceType, k.isBot, k.botName, pv); err != nil {
			return err
		}
	}

	stmtRef, err := tx.Prepare(`INSERT INTO agg_referer_hour(bucket, host, referer_host, pv)
		VALUES(?,?,?,?)
		ON CONFLICT(bucket, host, referer_host) DO UPDATE SET pv = pv + excluded.pv`)
	if err != nil {
		return err
	}
	defer stmtRef.Close()
	for k, pv := range refMap {
		if _, err = stmtRef.Exec(k.bucket, k.host, k.refererHost, pv); err != nil {
			return err
		}
	}

	err = tx.Commit()
	return err
}
