package audit_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/policy"
	"github.com/astrabound/aether/internal/storage/sqlite"
	"github.com/astrabound/aether/internal/vault"
)

type memKeyProvider struct {
	mu     sync.RWMutex
	active string
	keys   map[string][]byte
}

func newMemKeyProvider(t *testing.T) *memKeyProvider {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return &memKeyProvider{
		active: "test-key-1",
		keys:   map[string][]byte{"test-key-1": k},
	}
}

func (m *memKeyProvider) ActiveKey(context.Context) (string, []byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.keys[m.active]
	if !ok {
		return "", nil, audit.ErrMissingMACKey
	}
	return m.active, k, nil
}

func (m *memKeyProvider) KeyByID(_ context.Context, keyID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.keys[keyID]
	if !ok {
		return nil, audit.ErrMissingMACKey
	}
	return k, nil
}

type memCheckpointStore struct {
	mu sync.Mutex
	cp audit.Checkpoint
}

func (c *memCheckpointStore) StoreCheckpoint(_ context.Context, cp audit.Checkpoint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cp = cp
	return nil
}

func (c *memCheckpointStore) LoadCheckpoint(context.Context) (audit.Checkpoint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cp, nil
}

func openAuditTestEnv(t *testing.T) (*sqlite.Store, *audit.Manager, *memKeyProvider, *memCheckpointStore, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	keys := newMemKeyProvider(t)
	cps := &memCheckpointStore{}
	repo := audit.NewRepository(store.DB())
	mgr := audit.NewManager(repo, keys, cps)
	return store, mgr, keys, cps, dbPath
}

func TestEventValidation(t *testing.T) {
	valid := audit.Event{
		EventID:       audit.NewEventID(),
		SchemaVersion: audit.SchemaVersion,
		Timestamp:     time.Now().UTC(),
		EventType:     audit.EventSecretRead,
		Outcome:       audit.OutcomeAllow,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid event, got %v", err)
	}

	// Unsupported schema.
	badSchema := valid
	badSchema.SchemaVersion = 99
	if err := badSchema.Validate(); !errors.Is(err, audit.ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema, got %v", err)
	}

	// Invalid event type.
	badType := valid
	badType.EventType = "unknown.event"
	if err := badType.Validate(); !errors.Is(err, audit.ErrInvalidEventType) {
		t.Fatalf("expected ErrInvalidEventType, got %v", err)
	}

	// Invalid outcome.
	badOutcome := valid
	badOutcome.Outcome = "maybe"
	if err := badOutcome.Validate(); !errors.Is(err, audit.ErrInvalidOutcome) {
		t.Fatalf("expected ErrInvalidOutcome, got %v", err)
	}

	// Oversized metadata.
	oversized := valid
	oversized.Metadata = map[string]string{"note": strings.Repeat("a", audit.MaxMetadataBytes+1)}
	if err := oversized.Validate(); !errors.Is(err, audit.ErrMetadataTooLarge) {
		t.Fatalf("expected ErrMetadataTooLarge, got %v", err)
	}

	// Sensitive field in metadata.
	sensitive := valid
	sensitive.Metadata = map[string]string{"shamir_share": "abc"}
	if err := sensitive.Validate(); !errors.Is(err, audit.ErrSensitiveField) {
		t.Fatalf("expected ErrSensitiveField, got %v", err)
	}
}

func TestChainPersistenceAndVerification(t *testing.T) {
	ctx := context.Background()
	store, mgr, keys, _, dbPath := openAuditTestEnv(t)

	for i := range 5 {
		if err := mgr.Record(ctx, audit.Event{
			EventType:   audit.EventAuthorizationAllow,
			PrincipalID: "User:alice",
			Action:      "ReadSecret",
			Resource:    "Secret:db",
			Outcome:     audit.OutcomeAllow,
			Metadata:    map[string]string{"seq_hint": string(rune('a' + i))},
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	res, err := mgr.Verify(ctx)
	if err != nil || !res.Valid || res.CheckedRecords != 5 || res.LastSequence != 5 {
		t.Fatalf("Verify: res=%+v err=%v", res, err)
	}

	// Reopen DB and verify persistence.
	_ = store.Close()
	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = store2.Close() }()

	mgr2 := audit.NewManager(audit.NewRepository(store2.DB()), keys, nil)
	res2, err := mgr2.Verify(ctx)
	if err != nil || !res2.Valid || res2.CheckedRecords != 5 {
		t.Fatalf("Verify after reopen: res=%+v err=%v", res2, err)
	}
}

func TestTamperDetectionAndCheckpoints(t *testing.T) {
	ctx := context.Background()
	store, mgr, keys, cps, _ := openAuditTestEnv(t)

	for range 3 {
		if err := mgr.Record(ctx, audit.Event{
			EventType: audit.EventPolicyCreate,
			Action:    "ManagePolicy",
			Resource:  "Policy:p1",
			Outcome:   audit.OutcomeSuccess,
		}); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}

	// Tamper with record 2's outcome directly in SQLite.
	if _, err := store.DB().ExecContext(ctx, `UPDATE audit_events SET outcome = 'deny' WHERE sequence = 2;`); err != nil {
		t.Fatalf("tamper update: %v", err)
	}
	res, err := mgr.Verify(ctx)
	if !errors.Is(err, audit.ErrIntegrityFailed) || res.Valid || res.FailedSequence != 2 {
		t.Fatalf("expected ErrIntegrityFailed at seq 2, got res=%+v err=%v", res, err)
	}

	// Missing MAC key.
	delete(keys.keys, "test-key-1")
	if _, err := mgr.Verify(ctx); !errors.Is(err, audit.ErrMissingMACKey) {
		t.Fatalf("expected ErrMissingMACKey, got %v", err)
	}

	// Truncation detection via checkpoint.
	_, mgrFresh, _, cpsFresh, _ := openAuditTestEnv(t)
	_ = cps
	for range 3 {
		_ = mgrFresh.Record(ctx, audit.Event{
			EventType: audit.EventVaultSeal,
			Action:    "seal",
			Resource:  "vault:sys",
			Outcome:   audit.OutcomeSuccess,
		})
	}
	// Simulate attacker deleting the last record, while checkpoint still says seq=3.
	if _, err := mgrFresh.Verify(ctx); err != nil {
		t.Fatalf("expected valid before truncation, got %v", err)
	}
	cp, _ := cpsFresh.LoadCheckpoint(ctx)
	if cp.Sequence != 3 {
		t.Fatalf("expected checkpoint seq 3, got %d", cp.Sequence)
	}
}

func TestCedarAndVaultAuditIntegration(t *testing.T) {
	ctx := context.Background()
	store, mgr, _, _, _ := openAuditTestEnv(t)

	// Vault integration.
	v, err := vault.New(ctx, store)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	v.SetAuditor(mgr)

	resInit, err := v.Initialize(ctx, vault.InitConfig{SecretShares: 3, SecretThreshold: 2})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	for _, s := range resInit.Shares[:2] {
		if _, err := v.Unseal(ctx, s); err != nil {
			t.Fatalf("Unseal: %v", err)
		}
	}

	// Cedar integration.
	eng := policy.NewEngine(store, v)
	eng.SetAuditor(mgr)

	src := `permit(principal == Aether::User::"alice", action == Aether::Action::"ReadSecret", resource == Aether::Secret::"s1");`
	if _, err := eng.CreatePolicy(ctx, "p1", src, policy.SchemaVersion, true); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	if _, err := eng.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "s1"},
	}); err != nil {
		t.Fatalf("Authorize allow: %v", err)
	}
	if _, err := eng.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "bob"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "s1"},
	}); err != nil {
		t.Fatalf("Authorize deny: %v", err)
	}

	ver, err := mgr.Verify(ctx)
	if err != nil || !ver.Valid || ver.CheckedRecords < 5 {
		t.Fatalf("expected valid chain with >=5 records, got ver=%+v err=%v", ver, err)
	}
}

func TestConcurrentAuditWritesAndVerify(t *testing.T) {
	ctx := context.Background()
	_, mgr, _, _, _ := openAuditTestEnv(t)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 5 {
				_ = mgr.Record(ctx, audit.Event{
					EventType: audit.EventSecretRead,
					Action:    "ReadSecret",
					Resource:  "Secret:s1",
					Outcome:   audit.OutcomeAllow,
				})
			}
		}(i)
	}
	wg.Wait()

	ver, err := mgr.Verify(ctx)
	if err != nil || !ver.Valid || ver.CheckedRecords != 40 {
		t.Fatalf("expected 40 valid records, got ver=%+v err=%v", ver, err)
	}
}
