package api

import "fmt"

// The detail projection matches the aggregate columns used by each report.
// All identifiers are fixed here. Filters supplied by clients remain SQL parameters.
type hourlyTable struct {
	name, columns, detail string
}

var (
	ipHour = hourlyTable{"agg_ip_hour",
		"real_ip,country,province,city,isp,pv,bytes_sent,err_4xx,err_5xx,suspicious",
		"real_ip,country,province,city,isp,1,bytes_sent,status BETWEEN 400 AND 499,status>=500,(status IN (403,404,499) OR status>=500)"}
	geoHour     = hourlyTable{"agg_geo_hour", "country,province,city,isp,pv,bytes_sent", "country,province,city,isp,1,bytes_sent"}
	statusHour  = hourlyTable{"agg_status_hour", "status,pv", "status,1"}
	clientHour  = hourlyTable{"agg_client_hour", "os,browser,device_type,is_bot,bot_name,pv", "os,browser,device_type,is_bot,bot_name,1"}
	refererHour = hourlyTable{"agg_referer_hour", "referer_host,pv", "referer_host,1"}
	uriHour     = hourlyTable{"agg_uri_hour", "uri,pv,bytes_sent,err_count,req_time_sum,req_time_max", "uri,1,bytes_sent,status>=400,request_time,request_time"}
)

// For minute reports, use detail rows only at cut hours. The live hour
// already contains just the data received so far. For a historical comparison
// the ending hour must be cut too. Callers also filter bucket BETWEEN from AND to.
func (win queryWindow) hourly(t hourlyTable) string {
	return t.source(win.From, win.To, true)
}

func (t hourlyTable) source(from, to int64, live bool) string {
	first := (from + 3599) / 3600 * 3600
	end := (to + 1) / 3600 * 3600
	if live {
		end = (to/3600 + 1) * 3600
	}
	if first == from && (live || end == to+1) {
		return t.name
	}
	q := fmt.Sprintf("SELECT bucket,host,%s FROM %s WHERE bucket >= %d AND bucket < %d", t.columns, t.name, first, end)
	edge := func(lo, hi int64) {
		if lo < hi {
			q += fmt.Sprintf(" UNION ALL SELECT ts,host,%s FROM access_logs WHERE ts >= %d AND ts < %d", t.detail, lo, hi)
		}
	}
	edge(from, min(first, to+1))
	edge(max(end, first), to+1)
	return "(" + q + ")"
}
