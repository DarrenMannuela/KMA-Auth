package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DarrenMannuela/KMA-auth/internal/config"
	"github.com/DarrenMannuela/KMA-auth/internal/database"
	"github.com/DarrenMannuela/KMA-auth/internal/dto"
	"github.com/DarrenMannuela/KMA-auth/internal/util"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func validateOnce(t *testing.T, h *AuthHandler, token string) bool {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/internal/validate", h.Validate)
	req := httptest.NewRequest(http.MethodPost, "/internal/validate", strings.NewReader(`{"token":"`+token+`"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var res struct {
		Valid bool `json:"valid"`
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	return res.Valid
}

// Validate refreshes a session's idle window at most once a minute: the main
// backend asks on every API call, and each refresh is a database write.
func TestValidateRefreshesTheSessionAtMostOncePerMinute(t *testing.T) {
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "auth.sqlite"), SessionIdleTTL: 12 * time.Hour}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	db.Callback().Update().After("gorm:update").Register("count_writes", func(*gorm.DB) { writes.Add(1) })
	h := NewAuthHandler(db, cfg)

	user := dto.User{Email: "staff@example.test", PasswordHash: "x", Name: "Staff", Active: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stale := dto.Session{TokenHash: util.HashToken("stale"), UserID: user.ID, CSRFSecret: "c",
		LastSeenAt: now.Add(-2 * time.Minute), IdleExpiresAt: now.Add(time.Hour), ExpiresAt: now.Add(6 * time.Hour)}
	if err := db.Create(&stale).Error; err != nil {
		t.Fatal(err)
	}

	if !validateOnce(t, h, "stale") {
		t.Fatal("a live session should validate")
	}
	var got dto.Session
	db.First(&got, stale.ID)
	if time.Since(got.LastSeenAt) > 5*time.Second {
		t.Errorf("a minute-old session wasn't refreshed: last seen %v", got.LastSeenAt)
	}
	// The idle window is extended, but never past the absolute expiry.
	if !got.IdleExpiresAt.Equal(stale.ExpiresAt) && got.IdleExpiresAt.After(stale.ExpiresAt) {
		t.Errorf("idle expiry %v passed the absolute expiry %v", got.IdleExpiresAt, stale.ExpiresAt)
	}
	if got.IdleExpiresAt.Before(now.Add(5 * time.Hour)) {
		t.Errorf("idle expiry not extended: %v", got.IdleExpiresAt)
	}

	for i := 0; i < 5; i++ {
		if !validateOnce(t, h, "stale") {
			t.Fatal("still valid")
		}
	}
	if n := writes.Load(); n != 1 {
		t.Errorf("6 validates within a minute made %d writes, want 1", n)
	}

	// An idle-expired session is still refused, and nothing is written for it.
	idle := dto.Session{TokenHash: util.HashToken("idle"), UserID: user.ID, CSRFSecret: "c",
		LastSeenAt: now.Add(-13 * time.Hour), IdleExpiresAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	db.Create(&idle)
	if validateOnce(t, h, "idle") {
		t.Error("an idle-expired session validated")
	}

	// A deactivated user's session is refused even though it was just refreshed.
	db.Model(&user).Update("active", false)
	if validateOnce(t, h, "stale") {
		t.Error("a deactivated user's session validated")
	}
}
