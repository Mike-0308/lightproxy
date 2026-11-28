package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ---- 限速计数本身 ----

func TestEntryGuardLocksAfterRepeatedGuesses(t *testing.T) {
	g := newEntryGuard()
	const k = "203.0.113.9/32"
	for i := 0; i < entryFreeTries-1; i++ {
		if d := g.fail(k); d != 0 {
			t.Fatalf("第 %d 次猜错不该锁，却锁了 %s", i+1, d)
		}
	}
	if d := g.fail(k); d != entryBaseLock {
		t.Fatalf("第 %d 次应锁 %s，实际 %s", entryFreeTries, entryBaseLock, d)
	}
	if d := g.wait(k); d <= 0 || d > entryBaseLock {
		t.Fatalf("锁定期间 wait 应返回正数，实际 %s", d)
	}
	if d := g.fail(k); d != entryBaseLock*2 {
		t.Fatalf("再猜错应翻倍到 %s，实际 %s", entryBaseLock*2, d)
	}
	var last time.Duration
	for i := 0; i < 20; i++ {
		last = g.fail(k)
	}
	if last != entryMaxLock {
		t.Fatalf("连续猜应封顶在 %s，实际 %s", entryMaxLock, last)
	}
	g.reset(k)
	if g.wait(k) != 0 {
		t.Error("reset 后不该还锁着")
	}
	if g.wait("198.51.100.7/32") != 0 {
		t.Error("一个来源被锁不该牵连其他来源")
	}
}

func TestEntryGuessKeyPrefix(t *testing.T) {
	cases := []struct{ remote, want string }{
		{"203.0.113.9:1234", "203.0.113.9/32"},
		{"[2408:8207:1234:5678::1]:443", "2408:8207:1234:5678::/64"},
		{"[2408:8207:1234:5678::dead:beef]:443", "2408:8207:1234:5678::/64"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "http://panel.example.com/", nil)
		r.RemoteAddr = c.remote
		if got := entryGuessKey(r); got != c.want {
			t.Errorf("%s: 期望 %s，得到 %s", c.remote, c.want, got)
		}
	}
}

func TestEntryGuessExempt(t *testing.T) {
	for _, p := range []string{"/", "/favicon.ico", ""} {
		if !entryGuessExempt(p) {
			t.Errorf("%q 应豁免", p)
		}
	}
	for _, p := range []string{"/admin", "/hello", "/login"} {
		if entryGuessExempt(p) {
			t.Errorf("%q 不该豁免", p)
		}
	}
}

// ---- 入口接入点 ----

func newEntryTestApp(entryPath string) *App {
	c := DefaultConfig()
	c.Security.EntryPath = entryPath
	c.Security.RequireDomain = true
	c.Admin.User = "jxmike"
	c.Admin.Pass = "secret-pass"
	return &App{cfg: c, logs: NewLogBuffer(64, ""), entry: newEntryGuard()}
}

func entryReq(path, remote string, withCookie bool) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://panel.example.com"+path, nil)
	r.RemoteAddr = remote
	if withCookie {
		r.AddCookie(&http.Cookie{Name: entryCookieName, Value: r.Header.Get("X-Lp-Client")})
	}
	return r
}

func TestGuardedEntryLocksEnumeration(t *testing.T) {
	a := newEntryTestApp("/jxmike")
	const remote = "[2408:8207:1234:5678::99]:50000"

	// 前面若干次猜错：都回 404，前 9 次不锁
	for i := 0; i < entryFreeTries-1; i++ {
		rec := httptest.NewRecorder()
		if _, ok := a.guardedEntry(rec, entryReq("/guess"+string(rune('a'+i)), remote, false)); ok {
			t.Fatal("猜错不该放行")
		}
		if rec.Code != http.StatusNotFound {
			t.Fatalf("猜错应回 404，实际 %d", rec.Code)
		}
	}

	// 第 10 次触发锁定
	rec := httptest.NewRecorder()
	a.guardedEntry(rec, entryReq("/lastguess", remote, false))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("触发锁定那次也应回 404，实际 %d", rec.Code)
	}

	// 锁定期内：即使路径猜对了也进不去，且响应与猜错时一模一样
	rec2 := httptest.NewRecorder()
	if _, ok := a.guardedEntry(rec2, entryReq("/jxmike", remote, false)); ok {
		t.Fatal("锁定期间正确路径也不该放行")
	}
	if rec2.Code != http.StatusNotFound || rec2.Body.String() != "404 page not found\n" {
		t.Fatalf("锁定响应必须与普通 404 无差别，实际 %d %q", rec2.Code, rec2.Body.String())
	}

	// 换同一 /64 的另一个接口 ID 也仍在锁里
	rec3 := httptest.NewRecorder()
	if _, ok := a.guardedEntry(rec3, entryReq("/jxmike", "[2408:8207:1234:5678::77]:50000", false)); ok {
		t.Fatal("同一 /64 换接口 ID 不该绕过限速")
	}

	// 换网络就放行
	rec4 := httptest.NewRecorder()
	if _, ok := a.guardedEntry(rec4, entryReq("/jxmike", "[2408:8207:abcd:5678::1]:50000", false)); !ok {
		t.Error("不同 /64 应不受影响")
	}
}

func TestGuardedEntryCookieAndExempt(t *testing.T) {
	a := newEntryTestApp("/jxmike")
	const remote = "[2408:8207:1234:5678::99]:50000"

	// 根路径与 favicon 反复访问不计数，不会把自己锁在外面
	for i := 0; i < entryFreeTries+5; i++ {
		rec := httptest.NewRecorder()
		a.guardedEntry(rec, entryReq("/", remote, false))
		rec = httptest.NewRecorder()
		a.guardedEntry(rec, entryReq("/favicon.ico", remote, false))
	}
	rec := httptest.NewRecorder()
	if path, ok := a.guardedEntry(rec, entryReq("/jxmike", remote, false)); !ok || path != "/" {
		t.Fatalf("白名单访问不该触发限速，ok=%v path=%q", ok, path)
	}

	// 带票据的浏览器跳过限速：先把来源打满，再拿票据进门
	for i := 0; i < entryFreeTries+3; i++ {
		rec = httptest.NewRecorder()
		a.guardedEntry(rec, entryReq("/wrong"+string(rune('a'+i)), remote, false))
	}
	cfg := a.Config()
	tok := cfg.entryToken()
	r := entryReq("/jxmike", remote, false)
	r.AddCookie(&http.Cookie{Name: entryCookieName, Value: tok})
	rec = httptest.NewRecorder()
	if _, ok := a.guardedEntry(rec, r); !ok {
		t.Error("带有效票据应跳过限速")
	}
}

func TestGuardedEntryIgnoresSpoofedHeader(t *testing.T) {
	a := newEntryTestApp("/jxmike")
	// 非回环来源伪造内部头：计数键仍按真实来源，不能靠 header 洗白
	for i := 0; i < entryFreeTries+3; i++ {
		r := entryReq("/wrong"+string(rune('a'+i)), "203.0.113.9:50000", false)
		r.Header.Set(clientHeader, "127.0.0.1")
		rec := httptest.NewRecorder()
		a.guardedEntry(rec, r)
	}
	rec := httptest.NewRecorder()
	if _, ok := a.guardedEntry(rec, entryReq("/jxmike", "203.0.113.9:50000", false)); ok {
		t.Error("伪造内部头不能绕过限速")
	}
	// 真实的内网来源本来就豁免入口，不算枚举
	for i := 0; i < entryFreeTries+5; i++ {
		rec = httptest.NewRecorder()
		if _, ok := a.guardedEntry(rec, entryReq("/anything", "192.168.31.50:50000", false)); !ok {
			t.Fatal("内网来源应照常放行")
		}
	}
}

func TestGuardedEntryDisabledWithoutPath(t *testing.T) {
	a := newEntryTestApp("")
	rec := httptest.NewRecorder()
	if path, ok := a.guardedEntry(rec, entryReq("/anything", "203.0.113.9:1", false)); !ok || path != "/anything" {
		t.Fatal("没配入口路径时应完全放行")
	}
}
