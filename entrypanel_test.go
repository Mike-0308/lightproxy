package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIsPanelTarget(t *testing.T) {
	cases := []struct {
		target, adminListen string
		want                bool
	}{
		{"http://127.0.0.1:18080", "0.0.0.0:18080", true},
		{"http://localhost:18080", "0.0.0.0:18080", true},
		{"http://[::1]:18080", "0.0.0.0:18080", true},
		{"http://192.168.31.1:18080", "192.168.31.1:18080", true},
		{"http://127.0.0.1:18081", "0.0.0.0:18080", false},
		{"http://192.168.31.10:5000", "0.0.0.0:18080", false},
		{"http://127.0.0.1:5000", "0.0.0.0:18080", false},
	}
	for _, c := range cases {
		if got := isPanelTarget(c.target, c.adminListen); got != c.want {
			t.Errorf("isPanelTarget(%q,%q)=%v，期望 %v", c.target, c.adminListen, got, c.want)
		}
	}
}

// 安全入口只拦管理面板规则；业务反代规则不受影响，App 直接按域名访问即可。
// 业务域名下猜路径产生的 404 也不能算进入口枚举限速。
func TestEntryOnlyGuardsPanelRule(t *testing.T) {
	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "panel path=%s", r.URL.Path)
	}))
	defer panelSrv.Close()
	nasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "nas path=%s", r.URL.Path)
	}))
	defer nasSrv.Close()

	u, _ := url.Parse(panelSrv.URL)
	cfg := DefaultConfig()
	cfg.Admin.Listen = "0.0.0.0:" + u.Port()
	cfg.Security.EntryPath = "/entry"
	cfg.Security.RequireDomain = true
	cfg.Proxy = []Rule{
		{Name: "管理面板", Hosts: []string{"panel.example.com"}, Path: "/", Target: panelSrv.URL},
		{Name: "NAS", Hosts: []string{"nas.example.com"}, Path: "/", Target: nasSrv.URL},
	}
	a := &App{cfg: cfg, logs: NewLogBuffer(64, ""), entry: newEntryGuard()}
	p, err := NewProxy(cfg, a.logs)
	if err != nil {
		t.Fatal(err)
	}
	a.proxy.Store(p)

	send := func(host, path, remote string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		r.Host = host
		r.RemoteAddr = remote
		if cookie != nil {
			r.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		a.proxyHandler().ServeHTTP(rec, r)
		return rec
	}

	const ext = "198.51.100.9:1234"

	// 业务规则：不带入口路径、没有票据也直接放行
	rec := send("nas.example.com:8686", "/", ext, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "nas path=/" {
		t.Fatalf("业务域名应直接放行，得到 %d %q", rec.Code, rec.Body.String())
	}

	// 面板规则：不带入口路径回最普通的 404
	rec = send("panel.example.com:8686", "/", ext, nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != "404 page not found\n" {
		t.Fatalf("面板根路径应 404，得到 %d %q", rec.Code, rec.Body.String())
	}

	// 面板规则：带入口路径放行，前缀剥掉，种票据
	rec = send("panel.example.com:8686", "/entry", ext, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "panel path=/" {
		t.Fatalf("走入口进面板应剥掉前缀，得到 %d %q", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("走入口应种票据 cookie")
	}
	// 带票据访问面板静态资源
	rec = send("panel.example.com:8686", "/static/app.js", ext, cookies[0])
	if rec.Code != http.StatusOK || rec.Body.String() != "panel path=/static/app.js" {
		t.Fatalf("带票据的面板资源应放行，得到 %d %q", rec.Code, rec.Body.String())
	}

	// 业务域名的正常 404（未知域名）不消耗入口猜测计数：连打 30 次，面板入口仍能进
	for i := 0; i < entryFreeTries+20; i++ {
		rec = send("unknown.example.com:8686", fmt.Sprintf("/guess%d", i), ext, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("未知域名应 404，得到 %d", rec.Code)
		}
	}
	rec = send("panel.example.com:8686", "/entry", ext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("业务域名的 404 不应触发入口限速，得到 %d", rec.Code)
	}
}

// 敲门只认「管理面板登录成功」：失败登录、只访问入口路径都不算。
func TestKnockRecordedOnlyOnLoginSuccess(t *testing.T) {
	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer panelSrv.Close()
	u, _ := url.Parse(panelSrv.URL)

	cfg := DefaultConfig()
	cfg.Admin.Listen = "0.0.0.0:" + u.Port()
	cfg.Admin.User = "jxmike"
	cfg.Admin.Pass = "secret-pass"
	cfg.Security.EntryPath = "/entry"
	cfg.Security.KnockForward = boolPtr(true)
	cfg.Proxy = []Rule{{Name: "管理面板", Hosts: []string{"panel.example.com"}, Path: "/", Target: panelSrv.URL}}
	a := &App{
		cfg:      cfg,
		logs:     NewLogBuffer(64, ""),
		sessions: newSessionStore(time.Hour),
		login:    newLoginGuard(),
		entry:    newEntryGuard(),
	}
	p, err := NewProxy(cfg, a.logs)
	if err != nil {
		t.Fatal(err)
	}
	a.proxy.Store(p)

	login := func(user, pass, clientIP string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"user":%q,"pass":%q}`, user, pass)
		req := httptest.NewRequest(http.MethodPost, "http://panel.example.com/api/login", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:50000" // 反代转发到面板看起来是回环
		req.Header.Set(clientHeader, clientIP)
		rec := httptest.NewRecorder()
		a.handleLogin(rec, req)
		return rec
	}

	const ext6 = "2408:8207:abcd:1111::10"
	const ext6Other = "2408:8207:abcd:1111::99"
	const ext4 = "198.51.100.123"

	// 只访问面板入口路径：不再触发敲门
	r := httptest.NewRequest(http.MethodGet, "http://panel.example.com/entry", nil)
	r.Host = "panel.example.com"
	r.RemoteAddr = ext4 + ":5000"
	a.proxyHandler().ServeHTTP(httptest.NewRecorder(), r)
	if knocks.allowed(ext4 + ":1") {
		t.Fatal("只访问安全入口不应再把来源加进敲门放行名单")
	}

	// 登录失败：不敲门
	if rec := login("jxmike", "wrong-pass", ext6); rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码应 401，得到 %d", rec.Code)
	}
	if knocks.allowed("[" + ext6 + "]:1") {
		t.Fatal("登录失败不应放行来源")
	}

	// 登录成功：当前来源所在 /64 加入放行名单（同 /64 换接口 ID 也能用）
	if rec := login("jxmike", "secret-pass", ext6); rec.Code != http.StatusOK {
		t.Fatalf("正确密码应 200，得到 %d", rec.Code)
	}
	if !knocks.allowed("[" + ext6Other + "]:5000") {
		t.Fatal("登录成功后同一 /64 的来源应被放行")
	}
	if knocks.allowed("[2408:8207:abcd:2222::1]:5000") {
		t.Fatal("其他 /64 不应被放行")
	}
}
