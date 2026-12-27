package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"nginx-pulse/internal/db"
)

const (
	CookieName      = "np_session"
	maxFailures     = 5
	failureWindow   = 5 * time.Minute
	lockoutDuration = 15 * time.Minute
	defaultShortTTL = 24 * time.Hour
	defaultLongTTL  = 7 * 24 * time.Hour
)

type ctxKey string

const userCtxKey ctxKey = "auth_user"

type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	TokenVersion int    `json:"-"`
}

type Claims struct {
	UserID       int64  `json:"uid"`
	Username     string `json:"usr"`
	TokenVersion int    `json:"ver"`
	jwt.RegisteredClaims
}

type failRecord struct {
	attempts    []time.Time
	lockedUntil time.Time
}

type Manager struct {
	store        *db.Store
	secret       []byte
	cookieSecure bool

	mu       sync.Mutex
	failures map[string]*failRecord

	userMu    sync.RWMutex
	userCache map[int64]User
}

func NewManager(store *db.Store, secret string, cookieSecure bool) (*Manager, error) {
	if secret == "" {
		secret = store.GetSetting("jwt_secret", "")
		if secret == "" {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			secret = hex.EncodeToString(buf)
			if err := store.SetSetting("jwt_secret", secret); err != nil {
				return nil, err
			}
		}
	}
	return &Manager{
		store:        store,
		secret:       []byte(secret),
		cookieSecure: cookieSecure,
		failures:     make(map[string]*failRecord),
		userCache:    make(map[int64]User, 4),
	}, nil
}

func (m *Manager) HasAdmin() bool {
	var cnt int
	_ = m.store.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&cnt)
	return cnt > 0
}

func (m *Manager) EnsureEnvAdmin(username, password string) error {
	if username == "" || password == "" || m.HasAdmin() {
		return nil
	}
	return m.CreateAdmin(username, password)
}

func (m *Manager) CreateAdmin(username, password string) error {
	username = strings.TrimSpace(username)
	if len(username) < 2 || len(password) < 6 {
		return errors.New("用户名至少 2 位，密码至少 6 位")
	}
	if m.HasAdmin() {
		return errors.New("管理员账号已初始化")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = m.store.DB.Exec(
		`INSERT INTO users(username, password_hash, token_version, created_at, updated_at) VALUES(?, ?, 1, ?, ?)`,
		username, string(hash), now, now,
	)
	return err
}

func (m *Manager) UpdateCredentials(userID int64, currentPassword, newUsername, newPassword string) error {
	var curHash, curUser string
	err := m.store.DB.QueryRow(`SELECT username, password_hash FROM users WHERE id = ?`, userID).Scan(&curUser, &curHash)
	if err != nil {
		return errors.New("用户不存在")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(curHash), []byte(currentPassword)); err != nil {
		return errors.New("当前密码错误")
	}
	newUsername = strings.TrimSpace(newUsername)
	if newUsername == "" {
		newUsername = curUser
	}
	if len(newUsername) < 2 {
		return errors.New("用户名至少 2 位")
	}
	nextHash := curHash
	if newPassword != "" {
		if len(newPassword) < 6 {
			return errors.New("新密码至少 6 位")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		nextHash = string(h)
	}
	now := time.Now().Unix()
	_, err = m.store.DB.Exec(
		`UPDATE users SET username = ?, password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?`,
		newUsername, nextHash, now, userID,
	)
	if err == nil {
		m.userMu.Lock()
		delete(m.userCache, userID)
		m.userMu.Unlock()
	}
	return err
}

func (m *Manager) CheckLocked(ip string) (bool, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.failures[ip]
	if !ok {
		return false, 0
	}
	if time.Now().Before(rec.lockedUntil) {
		return true, time.Until(rec.lockedUntil)
	}
	return false, 0
}

func (m *Manager) recordFailure(ip, username, ua string) (locked bool, remaining time.Duration) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.failures[ip]
	if !ok {
		rec = &failRecord{}
		m.failures[ip] = rec
	}
	cutoff := now.Add(-failureWindow)
	kept := rec.attempts[:0]
	for _, t := range rec.attempts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	rec.attempts = kept

	status := 0
	if len(rec.attempts) >= maxFailures {
		rec.lockedUntil = now.Add(lockoutDuration)
		rec.attempts = nil
		locked = true
		remaining = lockoutDuration
		status = 2
	}
	// Trim map if too large (prune expired attempts too so 1-4 failure entries don't leak)
	if len(m.failures) > 1024 {
		for k, v := range m.failures {
			active := v.attempts[:0]
			for _, t := range v.attempts {
				if t.After(cutoff) {
					active = append(active, t)
				}
			}
			v.attempts = active
			if len(v.attempts) == 0 && now.After(v.lockedUntil) {
				delete(m.failures, k)
			}
		}
	}

	_, _ = m.store.DB.Exec(
		`INSERT INTO login_audit(ip, username, success, user_agent, created_at) VALUES(?, ?, ?, ?, ?)`,
		ip, username, status, ua, now.Unix(),
	)
	return locked, remaining
}

func (m *Manager) recordSuccess(ip, username, ua string) {
	m.mu.Lock()
	delete(m.failures, ip)
	m.mu.Unlock()
	_, _ = m.store.DB.Exec(
		`INSERT INTO login_audit(ip, username, success, user_agent, created_at) VALUES(?, ?, 1, ?, ?)`,
		ip, username, ua, time.Now().Unix(),
	)
}

func (m *Manager) Authenticate(ip, ua, username, password string, remember bool) (string, *User, time.Duration, error) {
	if locked, rem := m.CheckLocked(ip); locked {
		return "", nil, rem, errors.New("登录失败次数过多，请稍后再试")
	}

	var u User
	var hash string
	err := m.store.DB.QueryRow(
		`SELECT id, username, password_hash, token_version FROM users WHERE username = ?`,
		strings.TrimSpace(username),
	).Scan(&u.ID, &u.Username, &hash, &u.TokenVersion)
	if err != nil {
		locked, rem := m.recordFailure(ip, username, ua)
		if locked {
			return "", nil, rem, errors.New("连续失败次数过多，当前 IP 已临时锁定 15 分钟")
		}
		return "", nil, 0, errors.New("用户名或密码错误")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		locked, rem := m.recordFailure(ip, username, ua)
		if locked {
			return "", nil, rem, errors.New("连续失败次数过多，当前 IP 已临时锁定 15 分钟")
		}
		return "", nil, 0, errors.New("用户名或密码错误")
	}

	m.recordSuccess(ip, u.Username, ua)

	ttl := defaultShortTTL
	if remember {
		ttl = defaultLongTTL
	}
	now := time.Now()
	claims := Claims{
		UserID:       u.ID,
		Username:     u.Username,
		TokenVersion: u.TokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	if err != nil {
		return "", nil, 0, err
	}
	return signed, &u, ttl, nil
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   m.cookieSecure,
		MaxAge:   int(ttl.Seconds()),
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   m.cookieSecure,
		MaxAge:   -1,
	})
}

func (m *Manager) VerifyRequest(r *http.Request) (*User, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil, errors.New("unauthorized")
	}
	var claims Claims
	tok, err := jwt.ParseWithClaims(c.Value, &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return m.secret, nil
	})
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	m.userMu.RLock()
	cached, ok := m.userCache[claims.UserID]
	m.userMu.RUnlock()
	if ok {
		if cached.TokenVersion != claims.TokenVersion {
			return nil, errors.New("session revoked")
		}
		u := cached
		return &u, nil
	}

	var u User
	err = m.store.DB.QueryRow(
		`SELECT id, username, token_version FROM users WHERE id = ?`,
		claims.UserID,
	).Scan(&u.ID, &u.Username, &u.TokenVersion)
	if err != nil {
		return nil, errors.New("session revoked")
	}
	m.userMu.Lock()
	m.userCache[u.ID] = u
	m.userMu.Unlock()
	if u.TokenVersion != claims.TokenVersion {
		return nil, errors.New("session revoked")
	}
	return &u, nil
}

func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := m.VerifyRequest(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"未登录或会话已过期"}`))
			return
		}
		ctx := context.WithValue(r.Context(), userCtxKey, u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func UserFromContext(ctx context.Context) *User {
	u, _ := ctx.Value(userCtxKey).(*User)
	return u
}

// ClientIP extracts the client IP, only trusting proxy headers when the direct peer is loopback/private.
func ClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	peerIP := net.ParseIP(strings.TrimSpace(remoteHost))
	trustedProxy := peerIP != nil && (peerIP.IsLoopback() || peerIP.IsPrivate())

	if trustedProxy {
		// Managed Nginx sets X-Real-IP and appends its peer to XFF.
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			return ip.String()
		}
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
			return ip.String()
		}
	}
	return remoteHost
}
