package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	db        *pgxpool.Pool
	jwtSecret []byte
	dummyHash []byte // used to keep login timing the same for unknown users
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("missing required env var %s", k)
	}
	return v
}

func connectDB(ctx context.Context) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.Host = mustEnv("DB_HOST")
	cfg.ConnConfig.Port = 5432
	cfg.ConnConfig.User = mustEnv("DB_USER")
	cfg.ConnConfig.Password = mustEnv("DB_PASSWORD")
	cfg.ConnConfig.Database = mustEnv("DB_NAME")
	cfg.MaxConns = 10

	var pool *pgxpool.Pool
	for i := 1; i <= 30; i++ {
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				return pool, nil
			}
			pool.Close()
		}
		log.Printf("waiting for database (%d/30): %v", i, err)
		time.Sleep(2 * time.Second)
	}
	return nil, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func main() {
	ctx := context.Background()

	pool, err := connectDB(ctx)
	if err != nil {
		log.Fatalf("database connection failed: %v", err)
	}
	defer pool.Close()

	secret := mustEnv("JWT_SECRET")
	if len(secret) < 32 {
		log.Fatal("JWT_SECRET must be at least 32 characters")
	}
	app := &App{db: pool, jwtSecret: []byte(secret)}
	app.dummyHash = mustHash("not-a-real-password-for-timing")

	if err := app.migrate(ctx); err != nil {
		log.Fatalf("%v", err)
	}

	if err := app.seedSuperAdmin(ctx, mustEnv("SUPER_ADMIN_EMAIL"), mustEnv("SUPER_ADMIN_PASSWORD")); err != nil {
		log.Fatalf("seeding super admin failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "database down")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	loginLimit := newIPLimiter(10, time.Minute) // 10 sign-in attempts per minute per device
	mux.Handle("POST /api/auth/login", loginLimit.wrap(http.HandlerFunc(app.handleLogin)))
	mux.Handle("GET /api/me", app.requireAuth(http.HandlerFunc(app.handleMe)))
	mux.Handle("POST /api/auth/change-password", app.requireAuth(http.HandlerFunc(app.handleChangePassword)))
	mux.Handle("POST /api/admin/users", app.requireRole("super_admin")(http.HandlerFunc(app.handleCreateUser)))
	mux.Handle("POST /api/tasks", app.requireRole("task_admin", "super_admin")(http.HandlerFunc(app.handleCreateTask)))
	mux.Handle("GET /api/tasks", app.requireRole("task_admin", "manager_admin", "super_admin")(http.HandlerFunc(app.handleListTasks)))
	mux.Handle("GET /api/tasks/{id}", app.requireRole("task_admin", "manager_admin", "super_admin")(http.HandlerFunc(app.handleGetTask)))
	mux.Handle("POST /api/tasks/{id}/cancel", app.requireRole("task_admin", "super_admin")(http.HandlerFunc(app.handleCancelTask)))
    mux.Handle("POST /api/tasks/{id}/assign", app.requireRole("task_admin", "manager_admin", "super_admin")(http.HandlerFunc(app.handleAssignTask)))
    mux.Handle("GET /api/worker/tasks", app.requireRole("worker")(http.HandlerFunc(app.handleMyTasks)))
    mux.Handle("POST /api/worker/assignments/{id}/accept", app.requireRole("worker")(http.HandlerFunc(app.handleAcceptAssignment)))
    mux.Handle("POST /api/worker/assignments/{id}/decline", app.requireRole("worker")(http.HandlerFunc(app.handleDeclineAssignment)))
    mux.Handle("POST /api/worker/assignments/{id}/complete", app.requireRole("worker")(http.HandlerFunc(app.handleCompleteAssignment)))
    mux.Handle("GET /api/admin/users", app.requireRole("super_admin", "security_admin", "manager_admin")(http.HandlerFunc(app.handleListUsers)))
    mux.Handle("POST /api/admin/users/{id}/disable", app.requireRole("super_admin", "security_admin")(app.handleSetActive(false)))
    mux.Handle("POST /api/admin/users/{id}/enable", app.requireRole("super_admin", "security_admin")(app.handleSetActive(true)))
    mux.Handle("POST /api/admin/users/{id}/revoke-sessions", app.requireRole("super_admin", "security_admin")(http.HandlerFunc(app.handleRevokeSessions)))

	mux.Handle("POST /api/admin/users/import-workers", app.requireRole("super_admin")(http.HandlerFunc(app.handleImportWorkers)))
	mux.Handle("PATCH /api/admin/workers/{code}", app.requireRole("super_admin", "manager_admin")(http.HandlerFunc(app.handleUpdateWorker)))
	mux.Handle("GET /api/tasks/{id}/comments", app.requireRole("task_admin", "manager_admin", "super_admin", "worker")(http.HandlerFunc(app.handleListComments)))
	mux.Handle("POST /api/tasks/{id}/comments", app.requireRole("task_admin", "manager_admin", "super_admin", "worker")(http.HandlerFunc(app.handleAddComment)))

	registerWeb(mux)
	go app.leaseSweeper(ctx)

    srv := &http.Server{
		Addr:              ":8080",
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Println("AARVIX NEXUS server listening on :8080")
	log.Fatal(srv.ListenAndServe())
}
