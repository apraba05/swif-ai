package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

var errRedisDown = errors.New("dial tcp 127.0.0.1:6379: connect: connection refused")

type redisEntry struct {
	val     string
	expires time.Time
}

// RedisSim stands in for the real redis-master the chart points at. It is a
// plain map plus the counters we want on screen. All access happens while the
// caller holds World.mu, so it needs no lock of its own.
type RedisSim struct {
	Addr    string
	Up      bool
	TTL     time.Duration
	Latency time.Duration

	data map[string]redisEntry

	Hits    int
	Misses  int
	Writes  int
	Errors  int
	Evicted int

	// One bucket per simulation tick. bucketsPerSec of them make a second, so
	// the sparkline and the recent hit rate are both real sliding windows.
	opsBuckt  []int
	hitBuckt  []int
	missBuckt []int
}

const (
	bucketsPerSec = int(time.Second / tickInterval)
	bucketWindow  = bucketsPerSec * 4
)

func NewRedisSim(addr string) *RedisSim {
	return &RedisSim{
		Addr:      addr,
		Up:        true,
		TTL:       45 * time.Second,
		Latency:   700 * time.Microsecond,
		data:      map[string]redisEntry{},
		opsBuckt:  make([]int, bucketWindow),
		hitBuckt:  make([]int, bucketWindow),
		missBuckt: make([]int, bucketWindow),
	}
}

func (r *RedisSim) countOp() {
	r.opsBuckt[len(r.opsBuckt)-1]++
}

// Tick rolls the sliding windows and expires keys past their TTL.
func (r *RedisSim) Tick(now time.Time) {
	r.opsBuckt = append(r.opsBuckt[1:], 0)
	r.hitBuckt = append(r.hitBuckt[1:], 0)
	r.missBuckt = append(r.missBuckt[1:], 0)
	for k, e := range r.data {
		if now.After(e.expires) {
			delete(r.data, k)
			r.Evicted++
		}
	}
}

func (r *RedisSim) Get(key string) (string, error) {
	if !r.Up {
		r.Errors++
		return "", errRedisDown
	}
	r.countOp()
	e, ok := r.data[key]
	if !ok {
		r.Misses++
		r.missBuckt[len(r.missBuckt)-1]++
		return "", nil
	}
	r.Hits++
	r.hitBuckt[len(r.hitBuckt)-1]++
	return e.val, nil
}

func (r *RedisSim) Set(key, val string, now time.Time) error {
	if !r.Up {
		r.Errors++
		return errRedisDown
	}
	r.countOp()
	r.Writes++
	r.data[key] = redisEntry{val: val, expires: now.Add(r.TTL)}
	return nil
}

func (r *RedisSim) GetReport(key string) (*Report, error) {
	raw, err := r.Get(key)
	if err != nil || raw == "" {
		return nil, err
	}
	var rep Report
	if json.Unmarshal([]byte(raw), &rep) != nil {
		return nil, nil
	}
	return &rep, nil
}

func (r *RedisSim) SetReport(key string, rep *Report, now time.Time) error {
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	return r.Set(key, string(raw), now)
}

// FlushPrefix is what a policy rollout effectively does to the cache: every
// report keyed to the previous revision is dead the moment the ruleset changes.
func (r *RedisSim) FlushOtherRevs(rev int) int {
	n := 0
	prefix := fmt.Sprintf("compliance:v%d:", rev)
	for k := range r.data {
		if len(k) < len(prefix) || k[:len(prefix)] != prefix {
			delete(r.data, k)
			n++
		}
	}
	return n
}

type RedisView struct {
	Addr      string   `json:"addr"`
	Up        bool     `json:"up"`
	Keys      int      `json:"keys"`
	Hits      int      `json:"hits"`
	Misses    int      `json:"misses"`
	Writes    int      `json:"writes"`
	Errors    int      `json:"errors"`
	HitRate   float64  `json:"hitRate"`
	RecentHit float64  `json:"recentHitRate"`
	OpsPerS   float64  `json:"opsPerSec"`
	TTLSecs   int      `json:"ttlSecs"`
	Ops       []int    `json:"ops"`
	Sample    []string `json:"sample"`
}

func (r *RedisSim) View() RedisView {
	v := RedisView{
		Addr:    r.Addr,
		Up:      r.Up,
		Keys:    len(r.data),
		Hits:    r.Hits,
		Misses:  r.Misses,
		Writes:  r.Writes,
		Errors:  r.Errors,
		TTLSecs: int(r.TTL.Seconds()),
		Ops:     append([]int(nil), r.opsBuckt...),
	}
	if total := r.Hits + r.Misses; total > 0 {
		v.HitRate = float64(r.Hits) / float64(total) * 100
	}
	recentHits, recentMiss := 0, 0
	for i := range r.hitBuckt {
		recentHits += r.hitBuckt[i]
		recentMiss += r.missBuckt[i]
	}
	if total := recentHits + recentMiss; total > 0 {
		v.RecentHit = float64(recentHits) / float64(total) * 100
	}
	ops := 0
	for _, n := range r.opsBuckt[len(r.opsBuckt)-bucketsPerSec:] {
		ops += n
	}
	v.OpsPerS = float64(ops)
	for k := range r.data {
		v.Sample = append(v.Sample, k)
	}
	sort.Strings(v.Sample)
	if len(v.Sample) > 6 {
		v.Sample = v.Sample[:6]
	}
	return v
}
