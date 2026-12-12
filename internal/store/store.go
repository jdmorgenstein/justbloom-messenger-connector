// Package store implements whatsmeow's store interfaces over a session's
// vault (T120 edge cases 6.1 and 6.2). Every row lives in memory and in the
// vault under a logical name starting with "d:"; the vault transport maps the
// name to its HMAC'd key and encrypts the row.
//
// The rule that keeps Signal state safe (plan 6.6): nothing is acknowledged to
// Meta before the vault holds it. A write outside a decryption commits before
// the store method returns. DoDecryptionTxn collects every write made by the
// decryption (the changed session, any identity, the buffered plaintext) and
// commits them to the vault as one batch before it returns nil; when that
// commit fails the in-memory copy is left as it was and the error goes back to
// whatsmeow, which then sends no receipt, so Meta sends the message again.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waAdv"
	wastore "go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/keys"
	"google.golang.org/protobuf/proto"
)

// Committer writes one batch to the vault, all or nothing (compare-and-swap on
// the vault's revision). A nil value in puts is never sent; deletes are names.
type Committer interface {
	Commit(ctx context.Context, puts map[string][]byte, deletes []string) error
}

// CommitterFunc adapts a function to Committer.
type CommitterFunc func(ctx context.Context, puts map[string][]byte, deletes []string) error

// Commit calls f.
func (f CommitterFunc) Commit(ctx context.Context, puts map[string][]byte, deletes []string) error {
	return f(ctx, puts, deletes)
}

// Prefix is the vault prefix of every row this package writes.
const Prefix = "d:"

// BufferRetention is how long a processed ciphertext hash is kept (as whatsmeow's sqlstore).
const BufferRetention = 14 * 24 * time.Hour

// ErrCommit wraps a failed vault commit.
var ErrCommit = errors.New("store: vault commit failed")

type txKey struct{}

type txn struct {
	puts      map[string][]byte
	dels      map[string]bool
	plaintext []byte // what was decrypted
	session   bool   // a one-to-one session changed (not a group's sender key)
}

// Store is one session's whatsmeow store: every session-specific store, the
// global LID store and the device container.
type Store struct {
	mu     sync.RWMutex
	rows   map[string][]byte
	commit Committer
	// One decryption transaction at a time; other writes wait for it.
	txMu sync.Mutex
	now  func() time.Time
	// Unreadable says whether whatsmeow will be unable to read what it just
	// decrypted, which it then acknowledges and drops. The row it answers is
	// committed with the decryption, before that acknowledgement.
	Unreadable func(plaintext []byte) (name string, row []byte, aside bool)
	// CommitFailed hears that a message was left unacknowledged.
	CommitFailed func()
}

var (
	_ wastore.AllStores       = (*Store)(nil)
	_ wastore.DeviceContainer = (*Store)(nil)
)

// New makes a store over rows already restored from the vault (nil for a new session).
func New(rows map[string][]byte, commit Committer) *Store {
	s := &Store{rows: map[string][]byte{}, commit: commit, now: time.Now}
	for k, v := range rows {
		if strings.HasPrefix(k, Prefix) {
			s.rows[k] = slices.Clone(v)
		}
	}
	return s
}

// SetClock replaces the clock (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Rows is a copy of every committed row (for tests and the S2 proof's counts).
func (s *Store) Rows() map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte, len(s.rows))
	for k, v := range s.rows {
		out[k] = slices.Clone(v)
	}
	return out
}

func current(ctx context.Context) *txn {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(txKey{}).(*txn)
	return t
}

func (s *Store) get(ctx context.Context, key string) ([]byte, bool) {
	if t := current(ctx); t != nil {
		if t.dels[key] {
			return nil, false
		}
		if v, ok := t.puts[key]; ok {
			return v, true
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.rows[key]
	return v, ok
}

// keys lists the names with a prefix as the caller's transaction sees them.
func (s *Store) keys(ctx context.Context, prefix string) []string {
	seen := map[string]bool{}
	s.mu.RLock()
	for k := range s.rows {
		if strings.HasPrefix(k, prefix) {
			seen[k] = true
		}
	}
	s.mu.RUnlock()
	if t := current(ctx); t != nil {
		for k := range t.puts {
			if strings.HasPrefix(k, prefix) {
				seen[k] = true
			}
		}
		for k := range t.dels {
			delete(seen, k)
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// write applies puts and deletes: staged in the caller's decryption
// transaction, or committed to the vault before it returns.
func (s *Store) write(ctx context.Context, puts map[string][]byte, dels []string) error {
	if t := current(ctx); t != nil {
		for k, v := range puts {
			t.puts[k] = slices.Clone(v)
			delete(t.dels, k)
			t.session = t.session || strings.HasPrefix(k, sessionPrefix)
		}
		for _, k := range dels {
			delete(t.puts, k)
			t.dels[k] = true
		}
		return nil
	}
	s.txMu.Lock()
	defer s.txMu.Unlock()
	return s.apply(ctx, puts, dels)
}

func (s *Store) apply(ctx context.Context, puts map[string][]byte, dels []string) error {
	if len(puts) == 0 && len(dels) == 0 {
		return nil
	}
	if err := s.commit.Commit(ctx, puts, dels); err != nil {
		return fmt.Errorf("%w: %w", ErrCommit, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range puts {
		s.rows[k] = slices.Clone(v)
	}
	for _, k := range dels {
		delete(s.rows, k)
	}
	return nil
}

func (s *Store) put(ctx context.Context, key string, value []byte) error {
	return s.write(ctx, map[string][]byte{key: value}, nil)
}

func (s *Store) del(ctx context.Context, key ...string) error {
	if len(key) == 0 {
		return nil
	}
	return s.write(ctx, nil, key)
}

func (s *Store) putJSON(ctx context.Context, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.put(ctx, key, data)
}

func (s *Store) getJSON(ctx context.Context, key string, v any) (bool, error) {
	data, ok := s.get(ctx, key)
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(data, v)
}

// DoDecryptionTxn runs fn with its writes collected, then commits them as one
// vault batch (edge cases 6.2). Only when the vault answers does it return nil.
func (s *Store) DoDecryptionTxn(ctx context.Context, fn func(context.Context) error) error {
	if current(ctx) != nil {
		return fn(ctx)
	}
	s.txMu.Lock()
	defer s.txMu.Unlock()
	t := &txn{puts: map[string][]byte{}, dels: map[string]bool{}}
	if err := fn(context.WithValue(ctx, txKey{}, t)); err != nil {
		return err
	}
	dels := make([]string, 0, len(t.dels))
	for k := range t.dels {
		dels = append(dels, k)
	}
	sort.Strings(dels)
	if s.Unreadable != nil && t.plaintext != nil && t.session {
		if name, row, aside := s.Unreadable(t.plaintext); aside {
			t.puts[name] = row
		}
	}
	if err := s.apply(ctx, t.puts, dels); err != nil {
		if s.CommitFailed != nil {
			s.CommitFailed()
		}
		// whatsmeow acknowledges a message it cannot decrypt. Only its own
		// buffer error means "not now": no receipt, so Meta sends it again.
		return fmt.Errorf("%w: %w", whatsmeow.ErrEventBufferDB, err)
	}
	return nil
}

// ---------------------------------------------------------------- the device

type deviceRow struct {
	Noise          []byte    `json:"noise"`
	Identity       []byte    `json:"identity"`
	SignedPreKey   []byte    `json:"signedPreKey"`
	SignedPreKeyID uint32    `json:"signedPreKeyId"`
	SignedPreSig   []byte    `json:"signedPreSig"`
	RegistrationID uint32    `json:"registrationId"`
	AdvSecret      []byte    `json:"advSecret"`
	JID            string    `json:"jid,omitempty"`
	LID            string    `json:"lid,omitempty"`
	Account        []byte    `json:"account,omitempty"`
	Platform       string    `json:"platform,omitempty"`
	BusinessName   string    `json:"businessName,omitempty"`
	PushName       string    `json:"pushName,omitempty"`
	LIDMigration   int64     `json:"lidMigration,omitempty"`
	MetaNonce      string    `json:"metaNonce,omitempty"`
	FacebookUUID   string    `json:"facebookUuid,omitempty"`
	Saved          time.Time `json:"saved"`
}

const deviceKey = Prefix + "device"

// NewDevice makes a new encrypted-chat device on this store (as sqlstore's NewDevice).
func (s *Store) NewDevice() *wastore.Device {
	var reg [4]byte
	_, _ = rand.Read(reg[:])
	adv := make([]byte, 32)
	_, _ = rand.Read(adv)
	device := &wastore.Device{
		NoiseKey:       keys.NewKeyPair(),
		IdentityKey:    keys.NewKeyPair(),
		RegistrationID: binary.BigEndian.Uint32(reg[:]) & 0x3fff,
		AdvSecretKey:   adv,
	}
	device.SignedPreKey = device.IdentityKey.CreateSignedPreKey(1)
	s.attach(device)
	return device
}

func (s *Store) attach(device *wastore.Device) {
	device.Container = s
	device.SetAllStores(s)
	device.LIDs = s
	device.Initialized = true
}

// HasDevice says whether the vault holds a device.
func (s *Store) HasDevice() bool {
	_, ok := s.get(context.Background(), deviceKey)
	return ok
}

// LoadDevice restores the device from the vault rows.
func (s *Store) LoadDevice() (*wastore.Device, error) {
	var row deviceRow
	ok, err := s.getJSON(context.Background(), deviceKey, &row)
	if err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("store: no device in the vault")
	}
	if len(row.Noise) != 32 || len(row.Identity) != 32 || len(row.SignedPreKey) != 32 || len(row.SignedPreSig) != 64 {
		return nil, errors.New("store: malformed device row")
	}
	device := &wastore.Device{
		NoiseKey:              keys.NewKeyPairFromPrivateKey([32]byte(row.Noise)),
		IdentityKey:           keys.NewKeyPairFromPrivateKey([32]byte(row.Identity)),
		SignedPreKey:          &keys.PreKey{KeyPair: *keys.NewKeyPairFromPrivateKey([32]byte(row.SignedPreKey)), KeyID: row.SignedPreKeyID, Signature: (*[64]byte)(row.SignedPreSig)},
		RegistrationID:        row.RegistrationID,
		AdvSecretKey:          row.AdvSecret,
		Platform:              row.Platform,
		BusinessName:          row.BusinessName,
		PushName:              row.PushName,
		LIDMigrationTimestamp: row.LIDMigration,
		CompanionMetaNonce:    row.MetaNonce,
	}
	if row.JID != "" {
		jid, err := types.ParseJID(row.JID)
		if err != nil {
			return nil, err
		}
		device.ID = &jid
	}
	if row.LID != "" {
		lid, err := types.ParseJID(row.LID)
		if err != nil {
			return nil, err
		}
		device.LID = lid
	}
	if len(row.Account) > 0 {
		device.Account = &waAdv.ADVSignedDeviceIdentity{}
		if err := proto.Unmarshal(row.Account, device.Account); err != nil {
			return nil, err
		}
	}
	if row.FacebookUUID != "" {
		_ = device.FacebookUUID.UnmarshalText([]byte(row.FacebookUUID))
	}
	s.attach(device)
	return device, nil
}

// PutDevice saves the device's keys and identity (whatsmeow calls it through Device.Save).
func (s *Store) PutDevice(ctx context.Context, device *wastore.Device) error {
	row := deviceRow{
		Noise:          device.NoiseKey.Priv[:],
		Identity:       device.IdentityKey.Priv[:],
		SignedPreKey:   device.SignedPreKey.Priv[:],
		SignedPreKeyID: device.SignedPreKey.KeyID,
		SignedPreSig:   device.SignedPreKey.Signature[:],
		RegistrationID: device.RegistrationID,
		AdvSecret:      device.AdvSecretKey,
		Platform:       device.Platform,
		BusinessName:   device.BusinessName,
		PushName:       device.PushName,
		LIDMigration:   device.LIDMigrationTimestamp,
		MetaNonce:      device.CompanionMetaNonce,
		Saved:          s.now().UTC(),
	}
	if device.ID != nil {
		row.JID = device.ID.String()
	}
	if !device.LID.IsEmpty() {
		row.LID = device.LID.String()
	}
	if device.Account != nil {
		data, err := proto.Marshal(device.Account)
		if err != nil {
			return err
		}
		row.Account = data
	}
	if device.FacebookUUID.ID() != 0 || device.FacebookUUID.String() != "00000000-0000-0000-0000-000000000000" {
		row.FacebookUUID = device.FacebookUUID.String()
	}
	return s.putJSON(ctx, deviceKey, row)
}

// DeleteDevice removes the device and every store row from the vault.
func (s *Store) DeleteDevice(context.Context, *wastore.Device) error { return ErrKept }

// ErrKept is the answer to whatsmeow's own delete.
var ErrKept = errors.New("store: the device is kept")

// Forget deletes the device and every other d: row: a sign-out, and nothing else.
func (s *Store) Forget(ctx context.Context) error {
	return s.del(ctx, s.keys(ctx, Prefix)...)
}

// ---------------------------------------------------------------- identities and sessions

const (
	identityPrefix  = Prefix + "id:"
	sessionPrefix   = Prefix + "sess:"
	preKeyPrefix    = Prefix + "pk:"
	preKeyCounter   = Prefix + "pk-next"
	senderKeyPrefix = Prefix + "sk:"
)

func (s *Store) PutIdentity(ctx context.Context, address string, key [32]byte) error {
	return s.put(ctx, identityPrefix+address, key[:])
}
func (s *Store) DeleteAllIdentities(ctx context.Context, phone string) error {
	return s.del(ctx, s.keys(ctx, identityPrefix+phone+":")...)
}
func (s *Store) DeleteIdentity(ctx context.Context, address string) error {
	return s.del(ctx, identityPrefix+address)
}
func (s *Store) IsTrustedIdentity(ctx context.Context, address string, key [32]byte) (bool, error) {
	stored, ok := s.get(ctx, identityPrefix+address)
	if !ok {
		return true, nil
	}
	return bytes.Equal(stored, key[:]), nil
}

func (s *Store) GetSession(ctx context.Context, address string) ([]byte, error) {
	v, ok := s.get(ctx, sessionPrefix+address)
	if !ok {
		return nil, nil
	}
	return slices.Clone(v), nil
}
func (s *Store) HasSession(ctx context.Context, address string) (bool, error) {
	_, ok := s.get(ctx, sessionPrefix+address)
	return ok, nil
}
func (s *Store) GetManySessions(ctx context.Context, addresses []string) (map[string][]byte, error) {
	out := make(map[string][]byte, len(addresses))
	for _, a := range addresses {
		if v, ok := s.get(ctx, sessionPrefix+a); ok {
			out[a] = slices.Clone(v)
		} else {
			out[a] = nil
		}
	}
	return out, nil
}
func (s *Store) PutSession(ctx context.Context, address string, session []byte) error {
	return s.put(ctx, sessionPrefix+address, session)
}
func (s *Store) PutManySessions(ctx context.Context, sessions map[string][]byte) error {
	puts := make(map[string][]byte, len(sessions))
	for a, v := range sessions {
		puts[sessionPrefix+a] = v
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) DeleteAllSessions(ctx context.Context, phone string) error {
	return s.del(ctx, s.keys(ctx, sessionPrefix+phone+":")...)
}
func (s *Store) DeleteSession(ctx context.Context, address string) error {
	return s.del(ctx, sessionPrefix+address)
}

// MigratePNToLID moves a person's sessions, identities and sender keys from the phone form to the LID form, in one commit.
func (s *Store) MigratePNToLID(ctx context.Context, pn, lid types.JID) error {
	from, to := pn.SignalAddressUser(), lid.SignalAddressUser()
	puts := map[string][]byte{}
	var dels []string
	for _, prefix := range []string{sessionPrefix, identityPrefix} {
		for _, k := range s.keys(ctx, prefix+from) {
			rest := strings.TrimPrefix(k, prefix+from)
			if rest != "" && rest[0] != ':' && rest[0] != '.' {
				continue
			}
			v, _ := s.get(ctx, k)
			puts[prefix+to+rest] = v
			dels = append(dels, k)
		}
	}
	for _, k := range s.keys(ctx, senderKeyPrefix) {
		if !strings.Contains(k, "\x00"+from) {
			continue
		}
		v, _ := s.get(ctx, k)
		puts[strings.Replace(k, "\x00"+from, "\x00"+to, 1)] = v
		dels = append(dels, k)
	}
	return s.write(ctx, puts, dels)
}

// ---------------------------------------------------------------- pre-keys

type preKeyRow struct {
	Priv     []byte `json:"priv"`
	Uploaded bool   `json:"uploaded"`
}

func preKeyName(id uint32) string { return fmt.Sprintf("%s%08d", preKeyPrefix, id) }

func (s *Store) nextPreKeyID(ctx context.Context) uint32 {
	v, ok := s.get(ctx, preKeyCounter)
	if !ok || len(v) != 4 {
		return 1
	}
	return binary.BigEndian.Uint32(v)
}

func (s *Store) GetOrGenPreKeys(ctx context.Context, count uint32) ([]*keys.PreKey, error) {
	var out []*keys.PreKey
	for _, k := range s.keys(ctx, preKeyPrefix) {
		var row preKeyRow
		if ok, err := s.getJSON(ctx, k, &row); err != nil {
			return nil, err
		} else if !ok || row.Uploaded {
			continue
		}
		var id uint32
		_, _ = fmt.Sscanf(strings.TrimPrefix(k, preKeyPrefix), "%d", &id)
		out = append(out, &keys.PreKey{KeyPair: *keys.NewKeyPairFromPrivateKey([32]byte(row.Priv)), KeyID: id})
		if uint32(len(out)) == count {
			return out, nil
		}
	}
	next := s.nextPreKeyID(ctx)
	puts := map[string][]byte{}
	for uint32(len(out)) < count {
		pk := keys.NewPreKey(next)
		data, _ := json.Marshal(preKeyRow{Priv: pk.Priv[:]})
		puts[preKeyName(next)] = data
		out = append(out, pk)
		next++
	}
	if len(puts) > 0 {
		puts[preKeyCounter] = binary.BigEndian.AppendUint32(nil, next)
		if err := s.write(ctx, puts, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func (s *Store) GenOnePreKey(ctx context.Context) (*keys.PreKey, error) {
	next := s.nextPreKeyID(ctx)
	pk := keys.NewPreKey(next)
	data, _ := json.Marshal(preKeyRow{Priv: pk.Priv[:], Uploaded: true})
	if err := s.write(ctx, map[string][]byte{preKeyName(next): data, preKeyCounter: binary.BigEndian.AppendUint32(nil, next+1)}, nil); err != nil {
		return nil, err
	}
	return pk, nil
}
func (s *Store) GetPreKey(ctx context.Context, id uint32) (*keys.PreKey, error) {
	var row preKeyRow
	if ok, err := s.getJSON(ctx, preKeyName(id), &row); err != nil || !ok {
		return nil, err
	}
	return &keys.PreKey{KeyPair: *keys.NewKeyPairFromPrivateKey([32]byte(row.Priv)), KeyID: id}, nil
}
func (s *Store) RemovePreKey(ctx context.Context, id uint32) error { return s.del(ctx, preKeyName(id)) }
func (s *Store) MarkPreKeysAsUploaded(ctx context.Context, upToID uint32) error {
	puts := map[string][]byte{}
	for _, k := range s.keys(ctx, preKeyPrefix) {
		var id uint32
		_, _ = fmt.Sscanf(strings.TrimPrefix(k, preKeyPrefix), "%d", &id)
		var row preKeyRow
		if ok, err := s.getJSON(ctx, k, &row); err != nil {
			return err
		} else if !ok || row.Uploaded || id > upToID {
			continue
		}
		row.Uploaded = true
		data, _ := json.Marshal(row)
		puts[k] = data
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) UploadedPreKeyCount(ctx context.Context) (int, error) {
	n := 0
	for _, k := range s.keys(ctx, preKeyPrefix) {
		var row preKeyRow
		if ok, _ := s.getJSON(ctx, k, &row); ok && row.Uploaded {
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------- sender keys, app state

func (s *Store) PutSenderKey(ctx context.Context, group, user string, session []byte) error {
	return s.put(ctx, senderKeyPrefix+group+"\x00"+user, session)
}
func (s *Store) GetSenderKey(ctx context.Context, group, user string) ([]byte, error) {
	v, _ := s.get(ctx, senderKeyPrefix+group+"\x00"+user)
	return slices.Clone(v), nil
}

const (
	appKeyPrefix     = Prefix + "ask:"
	appVersionPrefix = Prefix + "asv:"
	appMACPrefix     = Prefix + "asm:"
)

func hexName(b []byte) string { return fmt.Sprintf("%x", b) }

func (s *Store) PutAppStateSyncKey(ctx context.Context, id []byte, key wastore.AppStateSyncKey) error {
	return s.putJSON(ctx, appKeyPrefix+hexName(id), key)
}
func (s *Store) GetAppStateSyncKey(ctx context.Context, id []byte) (*wastore.AppStateSyncKey, error) {
	var key wastore.AppStateSyncKey
	if ok, err := s.getJSON(ctx, appKeyPrefix+hexName(id), &key); err != nil || !ok {
		return nil, err
	}
	return &key, nil
}
func (s *Store) GetLatestAppStateSyncKeyID(ctx context.Context) ([]byte, error) {
	var best []byte
	var bestTS int64 = -1
	for _, k := range s.keys(ctx, appKeyPrefix) {
		var key wastore.AppStateSyncKey
		if ok, _ := s.getJSON(ctx, k, &key); ok && key.Timestamp > bestTS {
			bestTS = key.Timestamp
			var id []byte
			_, _ = fmt.Sscanf(strings.TrimPrefix(k, appKeyPrefix), "%x", &id)
			best = id
		}
	}
	return best, nil
}
func (s *Store) GetAllAppStateSyncKeys(ctx context.Context) ([]*wastore.AppStateSyncKey, error) {
	var out []*wastore.AppStateSyncKey
	for _, k := range s.keys(ctx, appKeyPrefix) {
		var key wastore.AppStateSyncKey
		if ok, _ := s.getJSON(ctx, k, &key); ok {
			out = append(out, &key)
		}
	}
	return out, nil
}

type appVersion struct {
	Version uint64 `json:"v"`
	Hash    []byte `json:"h"`
}

func (s *Store) PutAppStateVersion(ctx context.Context, name string, version uint64, hash [128]byte) error {
	return s.putJSON(ctx, appVersionPrefix+name, appVersion{version, hash[:]})
}
func (s *Store) GetAppStateVersion(ctx context.Context, name string) (uint64, [128]byte, error) {
	var v appVersion
	var hash [128]byte
	if ok, err := s.getJSON(ctx, appVersionPrefix+name, &v); err != nil || !ok {
		return 0, hash, err
	}
	copy(hash[:], v.Hash)
	return v.Version, hash, nil
}
func (s *Store) DeleteAppStateVersion(ctx context.Context, name string) error {
	return s.del(ctx, append(s.keys(ctx, appMACPrefix+name+"\x00"), appVersionPrefix+name)...)
}
func (s *Store) PutAppStateMutationMACs(ctx context.Context, name string, _ uint64, mutations []wastore.AppStateMutationMAC) error {
	puts := map[string][]byte{}
	for _, m := range mutations {
		puts[appMACPrefix+name+"\x00"+hexName(m.IndexMAC)] = m.ValueMAC
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) DeleteAppStateMutationMACs(ctx context.Context, name string, indexMACs [][]byte) error {
	dels := make([]string, len(indexMACs))
	for i, m := range indexMACs {
		dels[i] = appMACPrefix + name + "\x00" + hexName(m)
	}
	return s.del(ctx, dels...)
}
func (s *Store) GetAppStateMutationMAC(ctx context.Context, name string, indexMAC []byte) ([]byte, error) {
	v, _ := s.get(ctx, appMACPrefix+name+"\x00"+hexName(indexMAC))
	return slices.Clone(v), nil
}

// ---------------------------------------------------------------- contacts and chat settings

const (
	contactPrefix  = Prefix + "ct:"
	settingsPrefix = Prefix + "cs:"
	redactedPrefix = Prefix + "rp:"
)

func (s *Store) contact(ctx context.Context, user types.JID) types.ContactInfo {
	var info types.ContactInfo
	_, _ = s.getJSON(ctx, contactPrefix+user.String(), &info)
	return info
}
func (s *Store) PutPushName(ctx context.Context, user types.JID, pushName string) (bool, string, error) {
	info := s.contact(ctx, user)
	if info.PushName == pushName {
		return false, "", nil
	}
	previous := info.PushName
	info.Found, info.PushName = true, pushName
	return true, previous, s.putJSON(ctx, contactPrefix+user.String(), info)
}
func (s *Store) PutBusinessName(ctx context.Context, user types.JID, businessName string) (bool, string, error) {
	info := s.contact(ctx, user)
	if info.BusinessName == businessName {
		return false, "", nil
	}
	previous := info.BusinessName
	info.Found, info.BusinessName = true, businessName
	return true, previous, s.putJSON(ctx, contactPrefix+user.String(), info)
}
func (s *Store) PutContactName(ctx context.Context, user types.JID, fullName, firstName string) error {
	info := s.contact(ctx, user)
	info.Found, info.FullName, info.FirstName = true, fullName, firstName
	return s.putJSON(ctx, contactPrefix+user.String(), info)
}
func (s *Store) PutAllContactNames(ctx context.Context, contacts []wastore.ContactEntry) error {
	puts := map[string][]byte{}
	for _, c := range contacts {
		info := s.contact(ctx, c.JID)
		info.Found, info.FullName, info.FirstName = true, c.FullName, c.FirstName
		data, _ := json.Marshal(info)
		puts[contactPrefix+c.JID.String()] = data
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) PutManyRedactedPhones(ctx context.Context, entries []wastore.RedactedPhoneEntry) error {
	puts := map[string][]byte{}
	for _, e := range entries {
		puts[redactedPrefix+e.JID.String()] = []byte(e.RedactedPhone)
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) GetContact(ctx context.Context, user types.JID) (types.ContactInfo, error) {
	return s.contact(ctx, user), nil
}
func (s *Store) GetAllContacts(ctx context.Context) (map[types.JID]types.ContactInfo, error) {
	out := map[types.JID]types.ContactInfo{}
	for _, k := range s.keys(ctx, contactPrefix) {
		jid, err := types.ParseJID(strings.TrimPrefix(k, contactPrefix))
		if err != nil {
			continue
		}
		out[jid] = s.contact(ctx, jid)
	}
	return out, nil
}

func (s *Store) chatSettings(ctx context.Context, chat types.JID) types.LocalChatSettings {
	var cs types.LocalChatSettings
	_, _ = s.getJSON(ctx, settingsPrefix+chat.String(), &cs)
	return cs
}
func (s *Store) PutMutedUntil(ctx context.Context, chat types.JID, mutedUntil time.Time) error {
	cs := s.chatSettings(ctx, chat)
	cs.Found, cs.MutedUntil = true, mutedUntil
	return s.putJSON(ctx, settingsPrefix+chat.String(), cs)
}
func (s *Store) PutPinned(ctx context.Context, chat types.JID, pinned bool) error {
	cs := s.chatSettings(ctx, chat)
	cs.Found, cs.Pinned = true, pinned
	return s.putJSON(ctx, settingsPrefix+chat.String(), cs)
}
func (s *Store) PutArchived(ctx context.Context, chat types.JID, archived bool) error {
	cs := s.chatSettings(ctx, chat)
	cs.Found, cs.Archived = true, archived
	return s.putJSON(ctx, settingsPrefix+chat.String(), cs)
}
func (s *Store) PutWASARootSecretID(ctx context.Context, chat types.JID, id types.MessageID) error {
	return s.put(ctx, settingsPrefix+"wasa:"+chat.String(), []byte(id))
}
func (s *Store) GetWASARootSecretID(ctx context.Context, chat types.JID) (types.MessageID, error) {
	v, _ := s.get(ctx, settingsPrefix+"wasa:"+chat.String())
	return types.MessageID(v), nil
}
func (s *Store) GetChatSettings(ctx context.Context, chat types.JID) (types.LocalChatSettings, error) {
	return s.chatSettings(ctx, chat), nil
}

// ---------------------------------------------------------------- message secrets, privacy tokens, NCT salt

const (
	secretPrefix  = Prefix + "ms:"
	privacyPrefix = Prefix + "pt:"
	nctSaltKey    = Prefix + "nct"
)

type secretRow struct {
	Secret []byte `json:"secret"`
	Sender string `json:"sender"`
}

func secretName(chat, sender types.JID, id types.MessageID) string {
	return secretPrefix + chat.ToNonAD().String() + "\x00" + string(id)
}
func (s *Store) PutMessageSecrets(ctx context.Context, inserts []wastore.MessageSecretInsert) error {
	puts := map[string][]byte{}
	for _, in := range inserts {
		data, _ := json.Marshal(secretRow{in.Secret, in.Sender.ToNonAD().String()})
		puts[secretName(in.Chat, in.Sender, in.ID)] = data
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) PutMessageSecret(ctx context.Context, chat, sender types.JID, id types.MessageID, secret []byte) error {
	return s.PutMessageSecrets(ctx, []wastore.MessageSecretInsert{{Chat: chat, Sender: sender, ID: id, Secret: secret}})
}
func (s *Store) GetMessageSecret(ctx context.Context, chat, sender types.JID, id types.MessageID) ([]byte, types.JID, error) {
	var row secretRow
	if ok, err := s.getJSON(ctx, secretName(chat, sender, id), &row); err != nil || !ok {
		return nil, types.EmptyJID, err
	}
	jid, _ := types.ParseJID(row.Sender)
	return row.Secret, jid, nil
}

func (s *Store) PutPrivacyTokens(ctx context.Context, tokens ...wastore.PrivacyToken) error {
	puts := map[string][]byte{}
	for _, t := range tokens {
		data, _ := json.Marshal(t)
		puts[privacyPrefix+t.User.ToNonAD().String()] = data
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) GetPrivacyToken(ctx context.Context, user types.JID) (*wastore.PrivacyToken, error) {
	var t wastore.PrivacyToken
	if ok, err := s.getJSON(ctx, privacyPrefix+user.ToNonAD().String(), &t); err != nil || !ok {
		return nil, err
	}
	return &t, nil
}
func (s *Store) DeleteExpiredPrivacyTokens(ctx context.Context, cutoff time.Time) (int64, error) {
	var dels []string
	for _, k := range s.keys(ctx, privacyPrefix) {
		var t wastore.PrivacyToken
		if ok, _ := s.getJSON(ctx, k, &t); ok && t.Timestamp.Before(cutoff) {
			dels = append(dels, k)
		}
	}
	return int64(len(dels)), s.del(ctx, dels...)
}

func (s *Store) PutNCTSalt(ctx context.Context, salt []byte) error {
	return s.put(ctx, nctSaltKey, salt)
}
func (s *Store) GetNCTSalt(ctx context.Context) ([]byte, error) {
	v, _ := s.get(ctx, nctSaltKey)
	return slices.Clone(v), nil
}
func (s *Store) DeleteNCTSalt(ctx context.Context) error { return s.del(ctx, nctSaltKey) }

// ---------------------------------------------------------------- the decrypted-event buffer

const (
	bufferPrefix   = Prefix + "eb:"
	outgoingPrefix = Prefix + "eo:"
)

type bufferRow struct {
	Plaintext []byte    `json:"p,omitempty"`
	Inserted  time.Time `json:"i"`
	Server    time.Time `json:"s"`
}

func (s *Store) GetBufferedEvent(ctx context.Context, hash [32]byte) (*wastore.BufferedEvent, error) {
	var row bufferRow
	if ok, err := s.getJSON(ctx, bufferPrefix+hexName(hash[:]), &row); err != nil || !ok {
		return nil, err
	}
	return &wastore.BufferedEvent{Plaintext: row.Plaintext, InsertTime: row.Inserted, ServerTime: row.Server}, nil
}
func (s *Store) PutBufferedEvent(ctx context.Context, hash [32]byte, plaintext []byte, serverTimestamp time.Time) error {
	if t := current(ctx); t != nil {
		t.plaintext = plaintext
	}
	return s.putJSON(ctx, bufferPrefix+hexName(hash[:]), bufferRow{Plaintext: plaintext, Inserted: s.now().UTC(), Server: serverTimestamp})
}

// ClearBufferedEventPlaintext keeps the hash (a resend is then "already processed") and drops the text.
func (s *Store) ClearBufferedEventPlaintext(ctx context.Context, hash [32]byte) error {
	var row bufferRow
	if ok, err := s.getJSON(ctx, bufferPrefix+hexName(hash[:]), &row); err != nil || !ok {
		return err
	}
	row.Plaintext = nil
	return s.putJSON(ctx, bufferPrefix+hexName(hash[:]), row)
}
func (s *Store) DeleteOldBufferedHashes(ctx context.Context) error {
	cutoff := s.now().Add(-BufferRetention)
	var dels []string
	for _, k := range s.keys(ctx, bufferPrefix) {
		var row bufferRow
		if ok, _ := s.getJSON(ctx, k, &row); ok && row.Plaintext == nil && row.Inserted.Before(cutoff) {
			dels = append(dels, k)
		}
	}
	return s.del(ctx, dels...)
}

type outgoingRow struct {
	Format    string    `json:"f"`
	Plaintext []byte    `json:"p"`
	Inserted  time.Time `json:"i"`
}

func (s *Store) GetOutgoingEvent(ctx context.Context, chatJID, altChatJID types.JID, id types.MessageID) (string, []byte, error) {
	for _, chat := range []types.JID{chatJID, altChatJID} {
		if chat.IsEmpty() {
			continue
		}
		var row outgoingRow
		if ok, err := s.getJSON(ctx, outgoingPrefix+chat.String()+"\x00"+string(id), &row); err != nil {
			return "", nil, err
		} else if ok {
			return row.Format, row.Plaintext, nil
		}
	}
	return "", nil, nil
}
func (s *Store) AddOutgoingEvent(ctx context.Context, chatJID types.JID, id types.MessageID, format string, plaintext []byte) error {
	return s.putJSON(ctx, outgoingPrefix+chatJID.String()+"\x00"+string(id), outgoingRow{format, plaintext, s.now().UTC()})
}
func (s *Store) DeleteOldOutgoingEvents(ctx context.Context) error {
	cutoff := s.now().Add(-BufferRetention)
	var dels []string
	for _, k := range s.keys(ctx, outgoingPrefix) {
		var row outgoingRow
		if ok, _ := s.getJSON(ctx, k, &row); ok && row.Inserted.Before(cutoff) {
			dels = append(dels, k)
		}
	}
	return s.del(ctx, dels...)
}

// ---------------------------------------------------------------- LID mappings

const (
	lidPrefix = Prefix + "lid:" // lid user -> pn user
	pnPrefix  = Prefix + "pn:"  // pn user -> lid user
)

func (s *Store) PutManyLIDMappings(ctx context.Context, mappings []wastore.LIDMapping) error {
	puts := map[string][]byte{}
	for _, m := range mappings {
		puts[lidPrefix+m.LID.User] = []byte(m.PN.User)
		puts[pnPrefix+m.PN.User] = []byte(m.LID.User)
	}
	return s.write(ctx, puts, nil)
}
func (s *Store) PutLIDMapping(ctx context.Context, lid, jid types.JID) error {
	return s.PutManyLIDMappings(ctx, []wastore.LIDMapping{{LID: lid, PN: jid}})
}
func (s *Store) GetPNForLID(ctx context.Context, lid types.JID) (types.JID, error) {
	v, ok := s.get(ctx, lidPrefix+lid.User)
	if !ok {
		return types.EmptyJID, nil
	}
	return types.NewJID(string(v), types.DefaultUserServer), nil
}
func (s *Store) GetLIDForPN(ctx context.Context, pn types.JID) (types.JID, error) {
	v, ok := s.get(ctx, pnPrefix+pn.User)
	if !ok {
		return types.EmptyJID, nil
	}
	return types.NewJID(string(v), types.HiddenUserServer), nil
}
func (s *Store) GetManyLIDsForPNs(ctx context.Context, pns []types.JID) (map[types.JID]types.JID, error) {
	out := map[types.JID]types.JID{}
	for _, pn := range pns {
		if lid, _ := s.GetLIDForPN(ctx, pn); !lid.IsEmpty() {
			out[pn] = lid
		}
	}
	return out, nil
}
