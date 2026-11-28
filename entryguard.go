package main

// 安全入口路径的枚举限速。
//
// 入口是一道「隐藏门」：外人不知道路径就只能拿字典一个个试。随机路径让对方
// 猜不中，这里的限速让对方猜不动——同一个来源连续猜错太多次就暂时封一段时间，
// 封禁期间连猜对路径也按 404 处理，不回 429、不回任何提示，避免告诉扫描器
// 「这里有服务，而且我发现了你在猜」。
//
// 计数键沿用敲门名单的前缀规则：IPv4 精确到单个地址，IPv6 精确到 /64。
// Windows 隐私扩展会轮换接口 ID，按 /64 记才不会被换地址绕过。

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	entryFreeTries  = 10               // 前 10 次不计较，自己输错 URL 不至于被关在外面
	entryBaseLock   = 15 * time.Second // 第 11 次起锁 15 秒
	entryMaxLock    = 15 * time.Minute // 一直猜下去最多封 15 分钟
	entryMaxEntries = 4096             // 表上限，防止随机来源把小内存设备撑爆
	entryIdleGC     = time.Hour        // 表满时清掉一小时没动过的记录
)

type entryGuessState struct {
	fails int
	last  time.Time
	until time.Time
}

type entryGuard struct {
	mu sync.Mutex
	m  map[string]*entryGuessState
}

func newEntryGuard() *entryGuard { return &entryGuard{m: map[string]*entryGuessState{}} }

// wait 返回这个来源还要被挡多久，0 表示现在可以试。
func (g *entryGuard) wait(key string) time.Duration {
	if key == "" {
		return 0
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.m[key]; e != nil && now.Before(e.until) {
		return e.until.Sub(now)
	}
	return 0
}

// fail 记一次猜错，返回本次锁定时长（0 表示还没锁）。
func (g *entryGuard) fail(key string) time.Duration {
	if key == "" {
		return 0
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gcLocked(now)
	e := g.m[key]
	if e == nil {
		e = &entryGuessState{}
		g.m[key] = e
	}
	e.fails++
	e.last = now
	if e.fails < entryFreeTries {
		return 0
	}
	steps := e.fails - entryFreeTries
	if steps > 6 {
		steps = 6
	}
	d := entryBaseLock << uint(steps)
	if d > entryMaxLock {
		d = entryMaxLock
	}
	e.until = now.Add(d)
	return d
}

// reset 成功进门后清零。
func (g *entryGuard) reset(key string) {
	if key == "" {
		return
	}
	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
}

// gcLocked 只在表满时扫一遍，清掉「一小时没动过、且不在锁定期」的记录。
func (g *entryGuard) gcLocked(now time.Time) {
	if len(g.m) < entryMaxEntries {
		return
	}
	for k, e := range g.m {
		if now.Sub(e.last) > entryIdleGC && !now.Before(e.until) {
			delete(g.m, k)
		}
	}
}

// entryGuessKey 取限速计数键：与敲门名单同一颗粒度（IPv4 /32、IPv6 /64）。
// 解析不出来时返回空串，此时跳过限速，避免把来源异常的合法用户关在门外。
func entryGuessKey(r *http.Request) string {
	ip := realClientIP(r)
	if ip == "" {
		return ""
	}
	return knockKey(net.JoinHostPort(ip, "0"))
}

// entryGuessExempt 是「不算猜path」的请求：浏览器随手点根路径、自动请求 favicon
// 都是正常行为，记进去会把用户自己锁在外面。
func entryGuessExempt(path string) bool {
	return path == "/" || path == "/favicon.ico" || path == ""
}

// guardedEntry 在安全入口校验的前后接上枚举限速：
//   - 锁定期间一律 404（即使这次路径猜对了也不放行）
//   - 猜错且有来源才计数，白名单路径不计数
//   - 成功进门清零
//
// 拿到入口票据的浏览器直接跳过限速——它已经证明自己知道路径，没必要再数。
func (a *App) guardedEntry(w http.ResponseWriter, r *http.Request) (string, bool) {
	cfg := a.Config()
	if cfg.Security.EntryPath == "" {
		return r.URL.Path, true // 没配入口就无所谓枚举
	}
	if a.entry == nil {
		p, ok := cfg.entrySwitch(r) // 限速器缺席时退化为原逻辑
		if !ok {
			denyEntry(w)
		}
		return p, ok
	}
	key := entryGuessKey(r)
	known := cfg.entryCookieOK(r)
	if !known {
		if d := a.entry.wait(key); d > 0 {
			denyEntry(w)
			return "", false
		}
	}
	path, ok := cfg.entrySwitch(r)
	if !ok {
		if !known && !entryGuessExempt(r.URL.Path) {
			if lock := a.entry.fail(key); lock > 0 {
				a.logs.Warnf("安全入口路径枚举过多，来自 %s，已限速 %s（统一回 404）", key, lock.Round(time.Second))
			}
		}
		denyEntry(w)
		return "", false
	}
	if key != "" {
		a.entry.reset(key)
	}
	return path, true
}
