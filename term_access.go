package main

// 终端应用锁：与原来的 fn-webterm 行为一致——
//   - PBKDF2-HMAC-SHA256（20 万次）加盐保存密码哈希，不存明文；
//   - 解锁后发内存 token（24 小时有效），连续错 5 次锁 60 秒；
//   - 忘记密码可删除配置目录里的 term_access.json 重置。

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const (
	termAccessFile    = "term_access.json"
	termAccessIter    = 200000
	termAccessKeyLen  = 32
	termTokenTTL      = 24 * time.Hour
	termMaxFails      = 5
	termBlockSeconds  = 60
	termMaxPasswordLn = 256
)

type termAccessDisk struct {
	Enabled bool   `json:"enabled"`
	Salt    string `json:"salt"`
	Hash    string `json:"hash"`
	Iter    int    `json:"iter"`
}

type termAccess struct {
	mu      sync.RWMutex
	path    string
	enabled bool
	salt    []byte
	hash    []byte
	iter    int
}

func newTermAccess(cfgPath string) *termAccess {
	dir := filepath.Dir(cfgPath)
	if dir == "" {
		dir = "."
	}
	a := &termAccess{path: filepath.Join(dir, termAccessFile), iter: termAccessIter}
	a.reload()
	return a
}

// parseTermAccess 解析磁盘上的应用锁文件；格式不对或未启用返回 enabled=false。
func parseTermAccess(raw []byte) (enabled bool, salt, hash []byte, iter int) {
	var disk termAccessDisk
	if json.Unmarshal(raw, &disk) != nil || !disk.Enabled {
		return false, nil, nil, termAccessIter
	}
	salt, e1 := base64.StdEncoding.DecodeString(disk.Salt)
	hash, e2 := base64.StdEncoding.DecodeString(disk.Hash)
	if e1 != nil || e2 != nil || len(salt) < 8 || len(hash) != termAccessKeyLen {
		return false, nil, nil, termAccessIter
	}
	iter = disk.Iter
	if iter < 10000 {
		iter = termAccessIter
	}
	return true, salt, hash, iter
}

// reload 从磁盘重新加载应用锁状态（导入备份后调用）。
func (a *termAccess) reload() {
	enabled, salt, hash, iter := false, []byte(nil), []byte(nil), termAccessIter
	if raw, err := os.ReadFile(a.path); err == nil {
		enabled, salt, hash, iter = parseTermAccess(raw)
	}
	a.mu.Lock()
	a.enabled, a.salt, a.hash, a.iter = enabled, salt, hash, iter
	a.mu.Unlock()
}

func (a *termAccess) Enabled() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.enabled
}

func (a *termAccess) derive(password string, salt []byte, iter int) []byte {
	return pbkdf2.Key([]byte(password), salt, iter, termAccessKeyLen, sha256.New)
}

func (a *termAccess) Verify(password string) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	enabled, salt, hash, iter := a.enabled, a.salt, a.hash, a.iter
	a.mu.RUnlock()
	if !enabled {
		return true
	}
	got := a.derive(password, salt, iter)
	return subtle.ConstantTimeCompare(got, hash) == 1
}

func (a *termAccess) SetPassword(password string) error {
	if a == nil {
		return errors.New("应用锁未初始化")
	}
	if len(password) < 4 {
		return errors.New("密码至少 4 位")
	}
	if len(password) > termMaxPasswordLn {
		return errors.New("密码过长")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash := a.derive(password, salt, termAccessIter)
	disk := termAccessDisk{
		Enabled: true,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Hash:    base64.StdEncoding.EncodeToString(hash),
		Iter:    termAccessIter,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(a.path, 0o600)
	a.mu.Lock()
	a.enabled, a.salt, a.hash, a.iter = true, salt, hash, termAccessIter
	a.mu.Unlock()
	return nil
}

func (a *termAccess) Clear() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.enabled, a.salt, a.hash = false, nil, nil
	a.mu.Unlock()
	_ = os.Remove(a.path)
}

/* ---------- 令牌与限速（内存态） ---------- */

type termAuth struct {
	mu         sync.Mutex
	tokens     map[string]time.Time
	fails      int
	blockUntil time.Time
}

func newTermAuth() *termAuth {
	return &termAuth{tokens: map[string]time.Time{}}
}

func (t *termAuth) Issue() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	t.mu.Lock()
	for k, exp := range t.tokens {
		if !exp.After(now) {
			delete(t.tokens, k)
		}
	}
	t.tokens[token] = now.Add(termTokenTTL)
	t.mu.Unlock()
	return token
}

func (t *termAuth) Valid(token string) bool {
	if token == "" || t == nil {
		return false
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.tokens[token]
	if !ok {
		return false
	}
	if !exp.After(now) {
		delete(t.tokens, token)
		return false
	}
	return true
}

func (t *termAuth) Revoke(token string) {
	t.mu.Lock()
	delete(t.tokens, token)
	t.mu.Unlock()
}

func (t *termAuth) RevokeAll() {
	t.mu.Lock()
	t.tokens = map[string]time.Time{}
	t.mu.Unlock()
}

func (t *termAuth) WaitSeconds() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	left := time.Until(t.blockUntil)
	if left <= 0 {
		return 0
	}
	return int(left.Seconds()) + 1
}

func (t *termAuth) RecordFail() {
	t.mu.Lock()
	t.fails++
	if t.fails >= termMaxFails {
		t.blockUntil = time.Now().Add(termBlockSeconds * time.Second)
		t.fails = 0
	}
	t.mu.Unlock()
}

func (t *termAuth) ResetFail() {
	t.mu.Lock()
	t.fails = 0
	t.blockUntil = time.Time{}
	t.mu.Unlock()
}

// 实际取 token：头 X-Auth-Token 优先，其次查询参数 token。
func requestTermToken(header func(string) string, query func(string) string) string {
	if v := strings.TrimSpace(header("X-Auth-Token")); v != "" {
		return v
	}
	return strings.TrimSpace(query("token"))
}
