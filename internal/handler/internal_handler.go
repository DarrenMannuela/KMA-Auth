package handler

import (
	"log"
	"net/http"
	"time"

	"github.com/DarrenMannuela/KMA-auth/internal/dto"
	"github.com/DarrenMannuela/KMA-auth/internal/util"

	"github.com/gin-gonic/gin"
)

type validateRequest struct {
	// The raw session cookie value, forwarded verbatim by the caller
	// (it never leaves the browser -> main-backend -> auth-service
	// path, and never gets logged — see main.go's logger config).
	Token string `json:"token" binding:"required"`
}

// Validate lets the main KMA backend (a different service, same
// network) ask "is this session cookie currently valid, and who is
// it?" without needing to know how sessions are stored or share this
// service's database. Access to this route is gated by requireInternalKey
// in main.go, not by RequireSession — the caller here is a backend, not
// a browser.
func (h *AuthHandler) Validate(c *gin.Context) {
	var req validateRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token is required"})
		return
	}

	var sess dto.Session
	if err := h.DB.Where("token_hash = ?", util.HashToken(req.Token)).First(&sess).Error; err != nil {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	now := time.Now()
	if now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	var user dto.User
	if err := h.DB.First(&user, sess.UserID).Error; err != nil || !user.Active {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	// Refresh idle window here too, so a user active only via the main
	// backend's API (not calling this service directly) doesn't get
	// silently timed out. Only when the last refresh is a minute old (or
	// half the idle window, if that's shorter): this runs for every API call
	// the main backend checks, and writing each time made every call wait on
	// a serialized database write. The idle window stays accurate to the
	// minute, which is nothing against its 12 hours.
	refreshEvery := min(time.Minute, h.Cfg.SessionIdleTTL/2)
	if now.Sub(sess.LastSeenAt) >= refreshEvery {
		idle := now.Add(h.Cfg.SessionIdleTTL)
		if idle.After(sess.ExpiresAt) {
			idle = sess.ExpiresAt
		}
		// Best-effort: a transient write failure here shouldn't fail
		// validation for an otherwise-valid session — it just means the
		// idle window isn't extended for this particular call.
		err := h.DB.Model(&dto.Session{}).Where("id = ?", sess.ID).
			Updates(map[string]any{"last_seen_at": now, "idle_expires_at": idle}).Error
		if err != nil {
			log.Printf("[auth] warning: failed to refresh session %d idle expiry during validate: %v", sess.ID, err)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"valid": true,
		"user":  publicUser(user),
	})
}
