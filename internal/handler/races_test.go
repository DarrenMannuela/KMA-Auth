package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DarrenMannuela/KMA-auth/internal/config"
	"github.com/DarrenMannuela/KMA-auth/internal/database"
	"github.com/DarrenMannuela/KMA-auth/internal/dto"
	"github.com/gin-gonic/gin"
)

func raceHandler(t *testing.T) *AuthHandler {
	t.Helper()
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "auth.sqlite"), InviteTokenTTL: time.Hour, SessionIdleTTL: time.Hour, SessionAbsoluteTTL: 8 * time.Hour}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return NewAuthHandler(db, cfg)
}

// asUser runs handler as actor (what RequireSession would have set).
func asUser(h gin.HandlerFunc, actor dto.User, method, path, body string) int {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Handle(method, "/users/:id", func(c *gin.Context) { c.Set("auth_user", actor); h(c) })
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

// Two admins removing each other at the same moment can't leave nobody
// able to manage accounts: one of them is refused.
func TestTheLastAdminSurvivesAMutualRemoval(t *testing.T) {
	for _, op := range []string{"deactivate", "delete"} {
		h := raceHandler(t)
		a := dto.User{Email: "a-" + op + "@example.test", PasswordHash: "x", Name: "A", Role: "admin", Active: true}
		b := dto.User{Email: "b-" + op + "@example.test", PasswordHash: "x", Name: "B", Role: "admin", Active: true}
		if err := h.DB.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
		if err := h.DB.Create(&b).Error; err != nil {
			t.Fatal(err)
		}
		fn, method := h.DeactivateUser, http.MethodPost
		if op == "delete" {
			fn, method = h.DeleteUser, http.MethodDelete
		}
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i, pair := range [][2]dto.User{{a, b}, {b, a}} {
			wg.Add(1)
			go func(i int, actor, target dto.User) {
				defer wg.Done()
				codes[i] = asUser(fn, actor, method, "/users/"+strconv.Itoa(int(target.ID)), "{}")
			}(i, pair[0], pair[1])
		}
		wg.Wait()
		var active int64
		h.DB.Model(&dto.User{}).Where("role = ? AND active = ?", "admin", true).Count(&active)
		if active != 1 {
			t.Fatalf("%s: %d active admins left (answers %v), want 1", op, active, codes)
		}
	}
}

// One invite link opened twice at once lets exactly one person in.
func TestAnInviteWorksOnce(t *testing.T) {
	h := raceHandler(t)
	u := dto.User{Email: "new@example.test", PasswordHash: "x", Name: "New", Role: "staff", Active: true, MustChangePassword: true}
	if err := h.DB.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	link, err := h.createInviteToken(u)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := url.QueryUnescape(link[strings.Index(link, "token=")+len("token="):])
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/accept-invite", h.AcceptInvite)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, pw := range []string{"First-Password-2026!", "Second-Password-2026!"} {
		wg.Add(1)
		go func(i int, pw string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/accept-invite", strings.NewReader(`{"token":"`+token+`","new_password":"`+pw+`"}`))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			codes[i] = w.Code
		}(i, pw)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("answers %v: want exactly one 200", codes)
	}
	var sessions int64
	h.DB.Model(&dto.Session{}).Where("user_id = ?", u.ID).Count(&sessions)
	if sessions != 1 {
		t.Fatalf("%d sessions, want 1", sessions)
	}

}
