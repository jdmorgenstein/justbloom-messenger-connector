package proof

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// FileVault is one session's vault in one encrypted file. Each commit writes
// the next file beside it, syncs it and renames it, so a process killed at any
// moment leaves either the revision before or the one after. The key is never
// on disk: the parent hands it to each child over its standard input.
type FileVault struct {
	path string
	aead cipher.AEAD
	seen *observer // told which message rows were committed or refused; may be nil
	mu   sync.Mutex
	rows map[string][]byte
}

const vaultFile = "vault"

// While refuseFile is there every commit fails: the proof uses it to see what Meta does with what is not acknowledged.
const refuseFile = "refuse"

// While rereadFile is there the next child reads the backup of the chats it has live messages of again, from its start.
const rereadFile = "reread"

// reread opens the history import again for every chat a live message was delivered of. The connector reads the
// backup once; only this makes it read what was pushed before.
func reread(ctx context.Context, v *FileVault) error {
	rows, err := v.Load(ctx)
	if err != nil || len(rows["s:import"]) == 0 {
		return err
	}
	var imp map[string]json.RawMessage
	if err := json.Unmarshal(rows["s:import"], &imp); err != nil {
		return err
	}
	read := map[string]bool{}
	_ = json.Unmarshal(imp["read"], &read)
	for name := range rows {
		if thread, ok := strings.CutPrefix(name, "c:"); ok {
			delete(read, thread)
		}
	}
	imp["read"], _ = json.Marshal(read)
	imp["before"], imp["ended"], imp["started"] = []byte("{}"), []byte("false"), []byte("true")
	row, err := json.Marshal(imp)
	if err != nil {
		return err
	}
	return v.Commit(ctx, map[string][]byte{"s:import": row}, nil)
}

// OpenVault opens the vault in dir with a 32-byte key.
func OpenVault(dir string, key []byte) (*FileVault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	v := &FileVault{path: filepath.Join(dir, vaultFile), aead: aead, rows: map[string][]byte{}}
	raw, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	} else if err != nil {
		return nil, err
	}
	if len(raw) < aead.NonceSize() {
		return nil, errors.New("proof: damaged vault")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("proof: damaged vault")
	}
	defer clear(plain)
	return v, json.Unmarshal(plain, &v.rows)
}

// Load implements service.Vault.
func (v *FileVault) Load(context.Context) (map[string][]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return copyRows(v.rows), nil
}

// Commit implements service.Vault.
func (v *FileVault) Commit(_ context.Context, puts map[string][]byte, dels []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := os.Stat(filepath.Join(filepath.Dir(v.path), refuseFile)); err == nil {
		v.seen.commit("refused", puts)
		return errors.New("proof: refused on purpose")
	}
	next := copyRows(v.rows)
	for k, val := range puts {
		next[k] = append([]byte(nil), val...)
	}
	for _, k := range dels {
		delete(next, k)
	}
	plain, err := json.Marshal(next)
	if err != nil {
		return err
	}
	defer clear(plain)
	nonce := make([]byte, v.aead.NonceSize())
	_, _ = rand.Read(nonce)
	if err := writeSynced(v.path, v.aead.Seal(nonce, nonce, plain, nil)); err != nil {
		return err
	}
	v.rows = next
	v.seen.commit("row", puts)
	return nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path+".next", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(path+".next", path)
}

func copyRows(rows map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(rows))
	for k, v := range rows {
		out[k] = v
	}
	return out
}
