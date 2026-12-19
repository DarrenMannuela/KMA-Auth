package handler

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/DarrenMannuela/KMA-auth/internal/config"
	"github.com/DarrenMannuela/KMA-auth/internal/dto"
	mw "github.com/DarrenMannuela/KMA-auth/internal/middleware"
	"github.com/DarrenMannuela/KMA-auth/internal/util"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AuthHandler struct {
	DB  *gorm.DB
	Cfg config.Config
}

func NewAuthHandler(db *gorm.DB, cfg config.Config) *AuthHandler {
	return &AuthHandler{DB: db, Cfg: cfg}
}

type loginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required"`
	// TakeOver signs the account's other live session out, so this login
	// can go ahead (see the one-session check in Login).
	TakeOver bool `json:"take_over"`
}

// Login is intentionally generic in its failure responses — "invalid
// email or password" whether the account doesn't exist, is locked, or
// the password is wrong. Distinguishing those in the response lets an
// attacker enumerate valid emails; the account-lock state is only
// ever revealed to the account owner via a successful-auth path
// (there isn't one here on purpose).
func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "email and password are required"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))

	var user dto.User
	err := h.DB.Where("email = ?", email).First(&user).Error

	genericFail := func() {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"})
	}

	if err != nil {
		// Still run bcrypt against a dummy hash so a nonexistent-user
		// response doesn't return measurably faster than a
		// wrong-password one (timing side channel for user enumeration).
		util.CheckPassword("$2a$12$C6UzMDM.H6dfI/f/IKcEeO4X0M.7fmXPTgD3M6X4FGeaP.O1S8jCS", req.Password)
		genericFail()
		return
	}

	if user.LockedUntil != nil && time.Now().Before(*user.LockedUntil) {
		genericFail()
		return
	}

	if !util.CheckPassword(user.PasswordHash, req.Password) {
		// Only a wrong password counts toward the lockout. A deactivated
		// account is refused below with the same message, but its
		// attempts aren't counted: otherwise someone still trying the old
		// login would leave it locked when an admin turns it back on.
		if user.Active {
			h.registerFailedAttempt(&user)
		}
		genericFail()
		return
	}
	if !user.Active {
		genericFail()
		return
	}

	// Success — reset any failure count. Best-effort: if this write
	// fails, the login itself still proceeds (the password was already
	// verified) — worst case a stale failed-attempt count lingers and
	// is retried on the next successful login.
	user.FailedAttempts = 0
	user.LockedUntil = nil
	if err := h.DB.Model(&user).Select("FailedAttempts", "LockedUntil").Updates(map[string]interface{}{
		"failed_attempts": 0,
		"locked_until":    nil,
	}).Error; err != nil {
		log.Printf("[auth] warning: failed to reset failed-attempt count for user %d: %v", user.ID, err)
	}

	// One live session per account: if this user already has a
	// session that hasn't hit its absolute or idle expiry, refuse the
	// new login rather than silently creating a second session or
	// kicking the old one. The password was already verified above,
	// so a specific message here doesn't leak anything an attacker
	// could use — it only reveals account state to someone who
	// already has the correct password.
	//
	// The person can then choose to sign the other device out
	// (take_over): otherwise a phone that died or a browser left signed
	// in elsewhere locks them out until that session expires, hours
	// later. It's never silent — they're asked first — and it needs the
	// password, which is all waiting out the expiry would need too.
	now := time.Now()
	var existing dto.Session
	err = h.DB.Where("user_id = ? AND expires_at > ? AND idle_expires_at > ?", user.ID, now, now).
		First(&existing).Error
	takeOver := err == nil && req.TakeOver
	if takeOver && !user.TOTPEnabled {
		if err := h.DB.Where("user_id = ?", user.ID).Delete(&dto.Session{}).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not sign out the other device"})
			return
		}
		log.Printf("[auth] user %d signed in and signed out their other session", user.ID)
		err = gorm.ErrRecordNotFound // carry on as if there had been none
	} else if takeOver {
		// 2FA on: the other device is signed out only after the code
		// checks out (MFALogin), not on the password alone.
		err = gorm.ErrRecordNotFound
	}
	if err == nil {
		// Say when the other session ends by itself, so whoever is locked
		// out knows how long; it's the sooner of its two expiries. In
		// minutes rather than a clock time: the server's clock zone isn't
		// the reader's.
		ends := existing.ExpiresAt
		if existing.IdleExpiresAt.Before(ends) {
			ends = existing.IdleExpiresAt
		}
		c.JSON(http.StatusConflict, gin.H{
			"error":         "This account is already signed in on another device. Sign it out from here, log out there, or it signs out by itself " + untilText(time.Until(ends)) + ".",
			"ends_at":       ends,
			"can_take_over": true,
		})
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not verify session state"})
		return
	}

	// Password alone isn't enough for an account with 2FA on: hand back
	// a short-lived pending-mfa cookie instead of a real session, and
	// let MFALogin (totp_handler.go) finish the job once a code checks
	// out. Checked here, after every other reason to refuse has already
	// been ruled out, so a wrong password never reveals whether 2FA is
	// even on for an account (same non-disclosure reasoning as
	// genericFail above).
	if user.TOTPEnabled {
		if err := h.startPendingMFA(user.ID, takeOver, c); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not start sign-in"})
			return
		}
		c.JSON(http.StatusAccepted, gin.H{"mfa_required": true})
		return
	}

	session, rawToken, err := h.createSession(user.ID, c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not start session"})
		return
	}

	h.setSessionCookies(c, rawToken, session.CSRFSecret, session.ExpiresAt)
	c.JSON(http.StatusOK, gin.H{
		"user": publicUser(user),
	})
}

// startPendingMFA records that userID's password step just succeeded
// and sets the matching kma_mfa_pending cookie — see MFALogin
// (totp_handler.go) for how it's redeemed. Any earlier pending attempts
// for this user are cleared first: only the most recent login attempt
// should be redeemable, not every half-finished one from however far
// back within the TTL.
func (h *AuthHandler) startPendingMFA(userID uint, takeOver bool, c *gin.Context) error {
	if err := h.DB.Where("user_id = ?", userID).Delete(&dto.PendingMFA{}).Error; err != nil {
		return err
	}
	rawToken, err := util.GenerateToken()
	if err != nil {
		return err
	}
	pending := dto.PendingMFA{
		TokenHash: util.HashToken(rawToken),
		UserID:    userID,
		TakeOver:  takeOver,
		ExpiresAt: time.Now().Add(mfaPendingTTL),
	}
	if err := h.DB.Create(&pending).Error; err != nil {
		return err
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(mfaPendingCookieName, rawToken, int(mfaPendingTTL.Seconds()), "/", h.Cfg.CookieDomain, h.Cfg.IsProd, true)
	return nil
}

func (h *AuthHandler) registerFailedAttempt(user *dto.User) {
	user.FailedAttempts++
	updates := map[string]interface{}{"failed_attempts": user.FailedAttempts}
	if user.FailedAttempts >= h.Cfg.MaxFailedAttempts {
		lockUntil := time.Now().Add(h.Cfg.LockoutDuration)
		updates["locked_until"] = lockUntil
	}
	// Best-effort: a failure here just means this particular attempt
	// isn't counted, not that the login itself fails — genericFail()
	// still runs regardless in the caller.
	if err := h.DB.Model(user).Updates(updates).Error; err != nil {
		log.Printf("[auth] warning: failed to record failed login attempt for user %d: %v", user.ID, err)
	}
}

func (h *AuthHandler) createSession(userID uint, c *gin.Context) (*dto.Session, string, error) {
	rawToken, err := util.GenerateToken()
	if err != nil {
		return nil, "", err
	}
	csrfSecret, err := util.GenerateToken()
	if err != nil {
		return nil, "", err
	}

	now := time.Now()
	sess := dto.Session{
		TokenHash:     util.HashToken(rawToken),
		UserID:        userID,
		CSRFSecret:    csrfSecret,
		UserAgent:     c.Request.UserAgent(),
		IP:            c.ClientIP(),
		CreatedAt:     now,
		LastSeenAt:    now,
		ExpiresAt:     now.Add(h.Cfg.SessionAbsoluteTTL),
		IdleExpiresAt: now.Add(h.Cfg.SessionIdleTTL),
	}
	if err := h.DB.Create(&sess).Error; err != nil {
		return nil, "", err
	}
	return &sess, rawToken, nil
}

func (h *AuthHandler) setSessionCookies(c *gin.Context, rawToken, csrfSecret string, expires time.Time) {
	maxAge := int(time.Until(expires).Seconds())
	// Set once, before either SetCookie call below — gin applies
	// whatever SameSite was last set on the context to every cookie
	// written after it, so this one call covers both. Lax (not Strict)
	// so the session survives a normal top-level navigation into the
	// app from an external link/bookmark.
	c.SetSameSite(http.SameSiteLaxMode)
	// HttpOnly session cookie: never readable by JS, closing off the
	// most common exfiltration path (XSS reading document.cookie).
	c.SetCookie(mw.SessionCookieName, rawToken, maxAge, "/", h.Cfg.CookieDomain, h.Cfg.IsProd, true)
	// CSRF cookie is deliberately readable by JS — the frontend reads
	// it and echoes it back as a header; see middleware/csrf.go.
	c.SetCookie(mw.CSRFCookieName, csrfSecret, maxAge, "/", h.Cfg.CookieDomain, h.Cfg.IsProd, false)
}

// Logout destroys the current session server-side and clears cookies.
// Requires RequireSession to have already run.
func (h *AuthHandler) Logout(c *gin.Context) {
	sess := mw.CurrentSession(c)
	if sess != nil {
		// Best-effort: even if the server-side delete fails, the
		// cookies are still cleared below so this browser loses access
		// immediately — the stale row just expires naturally later.
		if err := h.DB.Delete(sess).Error; err != nil {
			log.Printf("[auth] warning: failed to delete session %d on logout: %v", sess.ID, err)
		}
	}
	mw.ClearSessionCookies(c, h.Cfg)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// closingGrace is how long a session lives on after its tab reports that
// it's closing. Long enough for a reload to come back and use it again
// (which slides the idle expiry back out), or for another KMA tab that's
// still open to (the frontend's src/utils/tabSession.ts has them do that);
// short enough that closing KMA really ends the session — and, since an
// account may only have one live session, frees it to sign in elsewhere
// within seconds rather than after the idle timeout.
const closingGrace = 20 * time.Second

// Closing is called by the frontend as a KMA tab closes. A page can't
// tell a close from a reload, so this doesn't end the session outright
// (that would log people out on every reload): it brings the idle expiry
// in to closingGrace from now, and any use of the session after that —
// the reloaded page, or another open tab — slides it back out as usual.
func (h *AuthHandler) Closing(c *gin.Context) {
	sess := mw.CurrentSession(c)
	if sess != nil {
		soon := time.Now().Add(closingGrace)
		if soon.Before(sess.IdleExpiresAt) {
			if err := h.DB.Model(&dto.Session{}).Where("id = ?", sess.ID).Update("idle_expires_at", soon).Error; err != nil {
				log.Printf("[auth] warning: failed to shorten closing session %d: %v", sess.ID, err)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// LogoutAll revokes every session for the current user — the
// "log out everywhere" button, also useful to call right after a
// password change.
func (h *AuthHandler) LogoutAll(c *gin.Context) {
	user := mw.CurrentUser(c)
	if err := h.DB.Where("user_id = ?", user.ID).Delete(&dto.Session{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not log out other sessions"})
		return
	}
	mw.ClearSessionCookies(c, h.Cfg)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// Me returns the caller's identity — the frontend calls this on load
// to figure out whether it already has a valid session.
func (h *AuthHandler) Me(c *gin.Context) {
	user := mw.CurrentUser(c)
	c.JSON(http.StatusOK, gin.H{"user": publicUser(*user)})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required"`
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	user := mw.CurrentUser(c)

	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "current_password and new_password are required"})
		return
	}
	// 403, not 401: the session is fine, only what was typed is wrong. The
	// app reads any 401 as "signed out" and sends the person to /login.
	if !util.CheckPassword(user.PasswordHash, req.CurrentPassword) {
		c.JSON(http.StatusForbidden, gin.H{"error": "current password is incorrect"})
		return
	}
	if err := util.ValidatePasswordStrength(req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	hash, err := util.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update password"})
		return
	}
	if err := h.DB.Model(&dto.User{}).Where("id = ?", user.ID).Updates(map[string]interface{}{
		"password_hash":        hash,
		"password_changed_at":  time.Now(),
		"must_change_password": false,
	}).Error; err != nil {
		// Do not report success or touch sessions below if the write
		// itself failed — the caller would otherwise be told to log in
		// again with a "new" password that was never actually saved.
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update password"})
		return
	}

	// Invalidate every session including this one — the new password
	// means the caller re-authenticates and gets a fresh session, and
	// any other device/browser that had the old session gets kicked
	// off too (important if the change was prompted by a suspected
	// compromise). Best-effort: the password write above already
	// succeeded, so a failure here doesn't change the response — worst
	// case a stale session lingers until its own expiry rather than
	// being revoked immediately.
	if err := h.DB.Where("user_id = ?", user.ID).Delete(&dto.Session{}).Error; err != nil {
		log.Printf("[auth] warning: failed to revoke sessions for user %d after password change: %v", user.ID, err)
	}
	mw.ClearSessionCookies(c, h.Cfg)

	c.JSON(http.StatusOK, gin.H{"ok": true, "message": "password changed, please log in again"})
}

func publicUser(u dto.User) gin.H {
	return gin.H{
		"id":                   u.ID,
		"email":                u.Email,
		"name":                 u.Name,
		"role":                 u.Role,
		"active":               u.Active,
		"must_change_password": u.MustChangePassword,
		"totp_enabled":         u.TOTPEnabled,
	}
}

// untilText says how long until something, roughly: "in about 5 minutes",
// "in about 3 hours".
func untilText(d time.Duration) string {
	switch m := int(d.Round(time.Minute).Minutes()); {
	case m <= 1:
		return "in about a minute"
	case m < 90:
		return fmt.Sprintf("in about %d minutes", m)
	default:
		return fmt.Sprintf("in about %d hours", int(d.Round(time.Hour).Hours()))
	}
}
