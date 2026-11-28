package main

import (
	"testing"
	"time"
)

// 反代端口和「HTTP 跳转监听」写成同一个端口时，不该再起第二个监听
// （内核会直接 EADDRINUSE），同端口的 http:// 已经由嗅探层跳转了。
func TestSameListenPort(t *testing.T) {
	yes := [][2]string{
		{":8686", ":8686"},
		{":8686", "0.0.0.0:8686"},
		{":8686", "[::]:8686"},
		{"0.0.0.0:8686", "[::]:8686"},
		{"  :8686  ", ":8686"},
	}
	for _, c := range yes {
		if !sameListenPort(c[0], c[1]) {
			t.Errorf("%q 与 %q 应算同一端口", c[0], c[1])
		}
	}

	no := [][2]string{
		{":8686", ":8687"},
		{":8686", ":80"},
		{":8686", ""},
		{"", ""},
		{":8686", "listen"},
	}
	for _, c := range no {
		if sameListenPort(c[0], c[1]) {
			t.Errorf("%q 与 %q 不该算同一端口", c[0], c[1])
		}
	}
}

// 同端口时防火墙只需要放行一次，别重复下发。
func TestLocalForwardPortsDedupSamePort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Listen = ":8686"
	cfg.TLS.Enable = true
	cfg.TLS.Redirect = true
	cfg.TLS.HTTPListen = ":8686"

	ports := localForwardPorts(cfg)
	count := 0
	for _, p := range ports {
		if p == 8686 {
			count++
		}
	}
	if count != 1 {
		t.Errorf("8686 应只出现一次，实际 %v", ports)
	}
}

// 登录失败要能锁住来源：前 4 次不管，第 5 次开始锁 15s，之后逐次翻倍。
func TestLoginGuardLocksAfterRepeatedFailures(t *testing.T) {
	g := newLoginGuard()
	const k = "203.0.113.9"
	for i := 0; i < loginFreeTries-1; i++ {
		if d := g.fail(k); d != 0 {
			t.Fatalf("第 %d 次失败不该锁定，却锁了 %s", i+1, d)
		}
		if g.wait(k) != 0 {
			t.Fatalf("第 %d 次失败后不该处于锁定状态", i+1)
		}
	}
	base := g.fail(k)
	if base != loginBaseLock {
		t.Fatalf("第 %d 次失败应锁 %s，实际 %s", loginFreeTries, loginBaseLock, base)
	}
	if d := g.wait(k); d <= 0 || d > loginBaseLock {
		t.Fatalf("锁定期间 wait 应返回正数且不超过 %s，实际 %s", loginBaseLock, d)
	}
	// 再错一次：锁定时长翻倍
	if d := g.fail(k); d != loginBaseLock*2 {
		t.Fatalf("再次失败应翻倍到 %s，实际 %s", loginBaseLock*2, d)
	}
	// 一直错下去不能超过上限
	var last time.Duration
	for i := 0; i < 20; i++ {
		last = g.fail(k)
	}
	if last != loginMaxLock {
		t.Fatalf("连续失败应封顶在 %s，实际 %s", loginMaxLock, last)
	}
	// 成功登录后清零，别人不受影响
	g.reset(k)
	if g.wait(k) != 0 {
		t.Error("reset 之后不该还被锁着")
	}
	if g.wait("198.51.100.7") != 0 {
		t.Error("一个来源被锁不该牵连其他来源")
	}
}

// 默认配置必须把敲门打开，否则升级后转发端口会对全网裸奔。
func TestKnockDefaultsOn(t *testing.T) {
	c := DefaultConfig()
	if !c.knockOn() {
		t.Fatal("默认应开启敲门放行")
	}
	if (SecurityConfig{}).KnockForward != nil {
		t.Error("零值应保持 nil，表示「没配过」而不是「明确关掉」")
	}
	if !(&Config{}).knockOn() {
		t.Error("空配置（老配置文件）也应视为开启")
	}
	c.Security.KnockForward = boolPtr(false)
	if c.knockOn() {
		t.Error("明确关掉时应返回 false")
	}
}

// 只填用户名不填密码等于没配，必须在校验阶段就报错，不能默默放行。
func TestRuleBasicAuthValidation(t *testing.T) {
	base := func() *Config {
		c := DefaultConfig()
		c.Proxy = []Rule{{Name: "nas", Hosts: []string{"nas.example.com"}, Path: "/", Target: "http://192.168.31.10:5000"}}
		return c
	}
	c := base()
	c.Proxy[0].BasicUser = "u"
	if err := c.Normalize(); err == nil {
		t.Error("只填用户名应报错")
	}
	c = base()
	c.Proxy[0].BasicPass = "p"
	if err := c.Normalize(); err == nil {
		t.Error("只填密码应报错")
	}
	c = base()
	c.Proxy[0].BasicUser = "a:b"
	c.Proxy[0].BasicPass = "p"
	if err := c.Normalize(); err == nil {
		t.Error("用户名带冒号应报错")
	}
	c = base()
	c.Proxy[0].BasicUser = "u"
	c.Proxy[0].BasicPass = "p"
	if err := c.Normalize(); err != nil {
		t.Errorf("用户名密码都填齐应通过: %v", err)
	}
}
