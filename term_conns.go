package main

// 终端连接存储：本机 / SSH / Telnet 三条连接保存在配置目录的 term_conns.json，
// 密码、私钥、私钥口令用 AES-256-GCM 加密后落盘，密钥在旁边的 term_key（0600）。
// 首次启动时会把旧版 config.json 里的 term.ssh 迁移进来。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	termConnsFile = "term_conns.json"
	termKeyFile   = "term_key"
	maxSecretLen  = 64 << 10 // 私钥文本上限，防止异常数据撑大内存
)

var termConnIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// TermConnection 是一条终端连接。加密字段不会直接返回给前端。
type TermConnection struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"` // local | ssh | telnet
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user,omitempty"`
	Auth        string `json:"auth,omitempty"` // password | key | none
	Shell       string `json:"shell,omitempty"` // 本机：可带参数，如 /bin/bash -l
	Cwd         string `json:"cwd,omitempty"`   // 初始目录
	Insecure    bool   `json:"insecure,omitempty"`
	KeyPath     string `json:"keyPath,omitempty"` // 私钥文件路径（旧配置迁移）
	PasswordEnc string `json:"password_enc,omitempty"`
	KeyEnc      string `json:"key_enc,omitempty"`
	KeyPassEnc  string `json:"key_pass_enc,omitempty"`
	Created     int64  `json:"created"`
}

// termConnPublic 是返回给前端的字段集合，只带「有没有」不带宽密文。
type termConnPublic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Auth        string `json:"auth"`
	Shell       string `json:"shell"`
	Cwd         string `json:"cwd"`
	Insecure    bool   `json:"insecure"`
	HasPassword bool   `json:"has_password"`
	HasKey      bool   `json:"has_key"`
	HasKeyPass  bool   `json:"has_key_pass"`
	Created     int64  `json:"created"`
}

func (c *TermConnection) public() termConnPublic {
	return termConnPublic{
		ID:          c.ID,
		Name:        c.Name,
		Type:        c.Type,
		Host:        c.Host,
		Port:        c.Port,
		User:        c.User,
		Auth:        c.Auth,
		Shell:       c.Shell,
		Cwd:         c.Cwd,
		Insecure:    c.Insecure,
		HasPassword: c.PasswordEnc != "",
		HasKey:      c.KeyEnc != "" || c.KeyPath != "",
		HasKeyPass:  c.KeyPassEnc != "",
		Created:     c.Created,
	}
}

type termConnsDisk struct {
	Version     int               `json:"version"`
	Connections []*TermConnection `json:"connections"`
}

type termConnStore struct {
	mu    sync.RWMutex
	dir   string
	path  string
	key   []byte
	conns []*TermConnection
}

// newTermConnStore 读取（或创建）连接存储，并在首次启动时从旧配置迁移 SSH 连接。
func newTermConnStore(cfgPath string, legacy []SSHConn) *termConnStore {
	dir := filepath.Dir(cfgPath)
	if dir == "" {
		dir = "."
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	s := &termConnStore{
		dir:  dir,
		path: filepath.Join(dir, termConnsFile),
	}
	s.key = loadOrCreateTermKey(dir)
	s.load()
	if len(s.conns) == 0 {
		now := time.Now().Unix()
		s.conns = append(s.conns, &TermConnection{
			ID: "local", Name: "本机 Shell", Type: "local", Auth: "none", Created: now,
		})
		for _, lc := range legacy {
			s.conns = append(s.conns, s.fromLegacy(lc, now))
		}
		s.saveLocked()
	}
	return s
}

func loadOrCreateTermKey(dir string) []byte {
	path := filepath.Join(dir, termKeyFile)
	if raw, err := os.ReadFile(path); err == nil {
		raw = []byte(strings.TrimSpace(string(raw)))
		if b, derr := hex.DecodeString(string(raw)); derr == nil && len(b) == 32 {
			return b
		}
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(path, []byte(hex.EncodeToString(key)), 0o600)
	_ = os.Chmod(path, 0o600)
	return key
}

func (s *termConnStore) load() {
	s.conns = s.readConns()
}

// readConns 从磁盘读出连接列表（无锁，供启动与导入备份后重载使用）。
func (s *termConnStore) readConns() []*TermConnection {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil
	}
	var disk termConnsDisk
	if json.Unmarshal(raw, &disk) != nil {
		return nil
	}
	out := make([]*TermConnection, 0, len(disk.Connections))
	for _, c := range disk.Connections {
		if c == nil || c.ID == "" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// reload 在导入备份后重新读取连接文件与加密密钥。
func (s *termConnStore) reload() {
	key := loadOrCreateTermKey(s.dir)
	conns := s.readConns()
	if len(conns) == 0 {
		conns = append(conns, &TermConnection{
			ID: "local", Name: "本机 Shell", Type: "local", Auth: "none", Created: time.Now().Unix(),
		})
	}
	s.mu.Lock()
	s.key = key
	s.conns = conns
	s.mu.Unlock()
}

func (s *termConnStore) saveLocked() {
	disk := termConnsDisk{Version: 1, Connections: s.conns}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return
	}
	_ = os.Chmod(tmp, 0o600)
	_ = os.Rename(tmp, s.path)
}

func (s *termConnStore) fromLegacy(lc SSHConn, now int64) *TermConnection {
	name := strings.TrimSpace(lc.Name)
	if name == "" {
		name = lc.Host
	}
	base := "cfg_" + sanitizeConnID(name)
	id := base
	for i := 2; s.idTakenLocked(id); i++ {
		id = base + "_" + strconv.Itoa(i)
	}
	c := &TermConnection{
		ID:       id,
		Name:     name,
		Type:     "ssh",
		Host:     strings.TrimSpace(lc.Host),
		Port:     lc.Port,
		User:     strings.TrimSpace(lc.User),
		Auth:     lc.Auth,
		KeyPath:  strings.TrimSpace(lc.KeyPath),
		Insecure: lc.Insecure,
		Created:  now,
	}
	if c.Port <= 0 {
		c.Port = 22
	}
	if c.User == "" {
		c.User = "root"
	}
	if c.Auth != "key" {
		c.Auth = "password"
	}
	if c.Auth == "password" && lc.Password != "" {
		c.PasswordEnc = s.encrypt(lc.Password)
	}
	if lc.KeyPass != "" {
		c.KeyPassEnc = s.encrypt(lc.KeyPass)
	}
	return c
}

func (s *termConnStore) idTakenLocked(id string) bool {
	for _, c := range s.conns {
		if c.ID == id {
			return true
		}
	}
	return false
}

func sanitizeConnID(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "conn"
	}
	if b.Len() > 24 {
		return b.String()[:24]
	}
	return b.String()
}

/* ---------- 加解密 ---------- */

func (s *termConnStore) encrypt(plain string) string {
	if plain == "" {
		return ""
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	sealed := gcm.Seal(nil, nonce, []byte(plain), []byte("lightproxy-term"))
	return "v1:" + base64.StdEncoding.EncodeToString(nonce) + ":" + base64.StdEncoding.EncodeToString(sealed)
}

func (s *termConnStore) decrypt(enc string) string {
	if enc == "" {
		return ""
	}
	parts := strings.Split(enc, ":")
	if len(parts) != 3 || parts[0] != "v1" {
		return ""
	}
	nonce, err1 := base64.StdEncoding.DecodeString(parts[1])
	sealed, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return ""
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return ""
	}
	plain, err := gcm.Open(nil, nonce, sealed, []byte("lightproxy-term"))
	if err != nil {
		return ""
	}
	return string(plain)
}

/* ---------- 查询与修改 ---------- */

func (s *termConnStore) list() []termConnPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]termConnPublic, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, c.public())
	}
	return out
}

// get 返回包含加密字段的连接副本。
func (s *termConnStore) get(id string) *TermConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.conns {
		if c.ID == id {
			cp := *c
			return &cp
		}
	}
	return nil
}

// getPublic 返回前端可见字段。
func (s *termConnStore) getPublic(id string) *termConnPublic {
	c := s.get(id)
	if c == nil {
		return nil
	}
	p := c.public()
	return &p
}

func (s *termConnStore) findByName(name string) *TermConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.conns {
		if c.Name == name {
			cp := *c
			return &cp
		}
	}
	return nil
}

type termConnInput struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	Auth          string `json:"auth"`
	Shell         string `json:"shell"`
	Cwd           string `json:"cwd"`
	KeyPath       string `json:"key_path"`
	Insecure      *bool  `json:"insecure"`
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	KeyPass       string `json:"key_pass"`
	ClearPassword bool   `json:"clear_password"`
	ClearKey      bool   `json:"clear_key"`
	ClearKeyPass  bool   `json:"clear_key_pass"`
}

func (s *termConnStore) save(in *termConnInput) (termConnPublic, error) {
	if in == nil {
		return termConnPublic{}, errors.New("请求格式错误")
	}
	if len(in.Password) > maxSecretLen || len(in.PrivateKey) > maxSecretLen || len(in.KeyPass) > 4096 {
		return termConnPublic{}, errors.New("密钥或密码内容过长")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	id := strings.TrimSpace(in.ID)
	var cur *TermConnection
	if id != "" {
		if !termConnIDRe.MatchString(id) {
			return termConnPublic{}, errors.New("连接 ID 不合法")
		}
		for _, c := range s.conns {
			if c.ID == id {
				cur = c
				break
			}
		}
	} else {
		for i := 0; i < 8; i++ {
			b := make([]byte, 4)
			_, _ = rand.Read(b)
			cand := "c_" + hex.EncodeToString(b)
			if !s.idTakenLocked(cand) {
				id = cand
				break
			}
		}
		if id == "" {
			return termConnPublic{}, errors.New("生成连接 ID 失败")
		}
	}

	next := &TermConnection{Created: time.Now().Unix()}
	if cur != nil {
		cp := *cur
		next = &cp
	}
	next.ID = id
	next.Name = strings.TrimSpace(in.Name)
	if next.Name == "" {
		next.Name = "未命名连接"
	}
	if r := []rune(next.Name); len(r) > 80 {
		next.Name = string(r[:80])
	}
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	if typ == "" {
		typ = next.Type
	}
	if typ == "" {
		typ = "local"
	}
	if typ != "local" && typ != "ssh" && typ != "telnet" {
		return termConnPublic{}, errors.New("连接类型只能是 local、ssh 或 telnet")
	}
	next.Type = typ
	next.Host = strings.TrimSpace(in.Host)
	if r := []rune(next.Host); len(r) > 255 {
		next.Host = string(r[:255])
	}
	next.User = strings.TrimSpace(in.User)
	if r := []rune(next.User); len(r) > 128 {
		next.User = string(r[:128])
	}
	next.Shell = strings.TrimSpace(in.Shell)
	if r := []rune(next.Shell); len(r) > 200 {
		next.Shell = string(r[:200])
	}
	next.Cwd = strings.TrimSpace(in.Cwd)
	if r := []rune(next.Cwd); len(r) > 500 {
		next.Cwd = string(r[:500])
	}
	next.KeyPath = strings.TrimSpace(in.KeyPath)
	if in.Insecure != nil {
		next.Insecure = *in.Insecure
	}

	switch typ {
	case "local":
		next.Host, next.Port, next.Auth = "", 0, "none"
		next.PasswordEnc, next.KeyEnc, next.KeyPassEnc = "", "", ""
		next.KeyPath = ""
	case "telnet":
		if next.Host == "" {
			return termConnPublic{}, errors.New("Telnet 连接需要填写主机地址")
		}
		next.Port = normalizePort(in.Port, 23)
		next.Auth = "none"
		next.PasswordEnc, next.KeyEnc, next.KeyPassEnc = "", "", ""
		next.KeyPath = ""
		next.Shell = ""
	case "ssh":
		if next.Host == "" {
			return termConnPublic{}, errors.New("SSH 连接需要填写主机地址")
		}
		if next.User == "" {
			next.User = "root"
		}
		next.Port = normalizePort(in.Port, 22)
		if in.Auth == "key" || in.Auth == "password" {
			next.Auth = in.Auth
		} else if next.Auth != "key" {
			next.Auth = "password"
		}
		next.Shell = ""
		if in.Password != "" {
			next.PasswordEnc = s.encrypt(in.Password)
		} else if in.ClearPassword {
			next.PasswordEnc = ""
		}
		if in.PrivateKey != "" {
			next.KeyEnc = s.encrypt(in.PrivateKey)
			next.KeyPath = ""
		} else if in.ClearKey {
			next.KeyEnc, next.KeyPath = "", ""
		}
		if in.KeyPass != "" {
			next.KeyPassEnc = s.encrypt(in.KeyPass)
		} else if in.ClearKeyPass {
			next.KeyPassEnc = ""
		}
	}

	if cur == nil {
		s.conns = append(s.conns, next)
	} else {
		for i, c := range s.conns {
			if c.ID == id {
				s.conns[i] = next
				break
			}
		}
	}
	s.saveLocked()
	return next.public(), nil
}

func normalizePort(p, def int) int {
	if p <= 0 || p > 65535 {
		return def
	}
	return p
}

func (s *termConnStore) remove(id string) error {
	if id == "" {
		return errors.New("缺少连接 ID")
	}
	if id == "local" {
		return errors.New("默认本机连接不可删除")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.conns {
		if c.ID == id {
			s.conns = append(s.conns[:i], s.conns[i+1:]...)
			s.saveLocked()
			return nil
		}
	}
	return fmt.Errorf("连接不存在")
}

/* ---------- 解密后的凭据读取（供终端 / 文件管理使用） ---------- */

// secrets 返回解密后的密码、私钥文本、私钥口令。
func (s *termConnStore) secrets(c *TermConnection) (password, keyText, keyPass string) {
	if c == nil {
		return "", "", ""
	}
	return s.decrypt(c.PasswordEnc), s.decrypt(c.KeyEnc), s.decrypt(c.KeyPassEnc)
}
