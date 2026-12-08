// kordex-keygen creates a new hub signing key and a matching operator trust bundle.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"kordex.local/api/protocol"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	privatePath := flag.String("private-file", "", "new private seed file (0600); never overwritten")
	publicPath := flag.String("public-file", "", "new JSON public trust bundle; never overwritten")
	flag.Parse()
	if *privatePath == "" || *publicPath == "" {
		return fmt.Errorf("private-file and public-file required")
	}
	a, err := filepath.Abs(*privatePath)
	if err != nil {
		return err
	}
	b, err := filepath.Abs(*publicPath)
	if err != nil {
		return err
	}
	if a == b {
		return fmt.Errorf("key paths must differ")
	}
	return createKeyPair(a, b)
}

func createKeyPair(privatePath, publicPath string) error {
	// Fail before creating either file when an output already exists. The
	// exclusive creates below still protect against a concurrent installer.
	if err := ensureAbsent(privatePath); err != nil {
		return fmt.Errorf("private key output is unavailable: %w", err)
	}
	if err := ensureAbsent(publicPath); err != nil {
		return fmt.Errorf("public trust output is unavailable: %w", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	bundle, err := json.MarshalIndent(map[string]string{protocol.KeyID(public): protocol.EncodeKey(public)}, "", "  ")
	if err != nil {
		return err
	}
	privateInfo, err := writeNew(privatePath, []byte(base64.RawStdEncoding.EncodeToString(private.Seed())+"\n"), 0600)
	if err != nil {
		return err
	}
	if _, err = writeNew(publicPath, append(bundle, '\n'), 0644); err != nil {
		// Do not leave an unusable private seed when the matching public trust
		// bundle could not be created. Remove only the inode created above.
		removeCreatedFile(privatePath, privateInfo)
		return fmt.Errorf("signing key pair creation failed while writing the public trust bundle: %w", err)
	}
	fmt.Println("Created signing key and public trust bundle; key ID:", protocol.KeyID(public))
	return nil
}

func ensureAbsent(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return os.ErrExist
	}
	if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) (os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, err
	}
	createdInfo, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, statErr
	}
	complete := false
	defer func() {
		if !complete {
			removeCreatedFile(path, createdInfo)
		}
	}()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	complete = true
	return createdInfo, nil
}

func removeCreatedFile(path string, createdInfo os.FileInfo) {
	if createdInfo == nil {
		return
	}
	currentInfo, err := os.Lstat(path)
	if err == nil && os.SameFile(createdInfo, currentInfo) {
		_ = os.Remove(path)
	}
}
