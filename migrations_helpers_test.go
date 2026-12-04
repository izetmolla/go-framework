package laravel_test

import (
	"context"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/feature"
	"go.laravel.com/laraveltest"
	"go.laravel.com/queue"
	"go.laravel.com/session"
	"go.laravel.com/workflow"
)

type sampleWorkflow struct {
	Name string `json:"name"`
}

func (w sampleWorkflow) Handle(run *workflow.Run) (string, error) {
	return "hello " + w.Name, nil
}

func TestFrameworkTableMigrationHelpers(t *testing.T) {
	flag := feature.Define("migration_helper_flag", func(ctx context.Context, _ feature.Global) (bool, error) {
		return true, nil
	})

	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000001_create_cache_table", Run: cache.CreateTables},
			{Name: "0001_01_01_000002_create_jobs_table", Run: queue.CreateTables},
			{Name: "0001_01_01_000003_create_sessions_table", Run: session.CreateTable},
			{Name: "0001_01_01_000006_create_refresh_tokens_table", Run: auth.CreateRefreshTokenTable},
			{Name: "0001_01_01_000004_create_features_table", Run: feature.CreateTable},
			{Name: "0001_01_01_000005_create_workflow_tables", Run: workflow.CreateTables},
		},
		Features:  []feature.Definition{flag},
		Workflows: []any{sampleWorkflow{}},
	},
		laraveltest.Env(map[string]string{
			"DATABASE_URL":     "sqlite::memory:",
			"CACHE_STORE":      "database",
			"SESSION_DRIVER":   "database",
			"FEATURE_STORE":    "database",
			"QUEUE_CONNECTION": "database",
			"WORKFLOW_STORE":   "database",
		}),
		laraveltest.RefreshDatabase,
	)

	ctx := client.Context()

	// Cache + locks tables work.
	if err := cache.Put(ctx, "k", "v", time.Minute); err != nil {
		t.Fatalf("cache.Put failed: %v", err)
	}
	if ok, err := cache.Lock("l", time.Minute).Acquire(ctx); err != nil || !ok {
		t.Fatalf("cache.Lock Acquire failed: %v, %v", ok, err)
	}

	// Feature table works.
	if active, err := feature.Active(ctx, flag); err != nil || !active {
		t.Fatalf("feature.Active failed: %v, %v", active, err)
	}

	// Workflow tables work.
	if _, err := workflow.Start(ctx, sampleWorkflow{Name: "Go"}); err != nil {
		t.Fatalf("workflow.Start failed: %v", err)
	}

	// Sessions & queue tables exist and accept writes.
	client.AssertDatabaseCount("sessions", 0)
	client.AssertDatabaseCount("refresh_tokens", 0)
	client.AssertDatabaseCount("jobs", 1)
	client.AssertDatabaseCount("failed_jobs", 0)
	client.AssertDatabaseCount("job_batches", 0)
	client.AssertDatabaseCount("job_batch_jobs", 0)
	client.AssertDatabaseCount("workflow_runs", 1)
}
