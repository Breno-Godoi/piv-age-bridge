// SPDX-License-Identifier: MIT
package bridge

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

const KeySize = 64

// UnlockRequest travels only over the helper's standard-input pipe.
type UnlockRequest struct {
	PIN      string `json:"pin"`
	Identity string `json:"identity"`
}

// Seal creates a new envelope containing a random VeraCrypt keyfile. It never
// writes the plaintext key and never overwrites an existing envelope.
func (config *Config) Seal() error {
	recipients := make([]age.Recipient, 0, len(config.Identities))
	seen := make(map[string]bool)
	for _, name := range config.Identities {
		identity, err := config.loadIdentity(name)
		if err != nil {
			return err
		}
		if seen[identity.recipient] {
			return errors.New("each enrolled YubiKey recipient must be distinct")
		}
		seen[identity.recipient] = true
		recipient, err := tag.ParseHybridRecipient(identity.recipient)
		if err != nil {
			return errors.New("a configured public recipient is invalid")
		}
		recipients = append(recipients, recipient)
	}
	name, _ := relativePath(config.KeyEnvelope)
	file, err := config.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot create a new key envelope; an existing envelope is always preserved")
	}
	complete := false
	defer func() {
		file.Close()
		if !complete {
			config.root.Remove(name)
		}
	}()
	key := make([]byte, KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return errors.New("cannot generate the vault key")
	}
	writer, err := age.Encrypt(file, recipients...)
	if err != nil {
		return errors.New("cannot create the encrypted key envelope")
	}
	if _, err := writer.Write(key); err != nil {
		return errors.New("cannot write the encrypted key envelope")
	}
	if err := writer.Close(); err != nil {
		return errors.New("cannot finish the encrypted key envelope")
	}
	if file.Sync() != nil || file.Close() != nil {
		return errors.New("cannot flush the encrypted key envelope")
	}
	complete = true
	return nil
}

// Unlock authenticates once with the selected existing PIV identity. The caller
// must clear the returned buffer after handing it to the vault engine.
func (config *Config) Unlock(request UnlockRequest) ([]byte, error) {
	identity, err := config.loadIdentity(request.Identity)
	if err != nil {
		return nil, err
	}
	if !validPIN(request.PIN) {
		return nil, errors.New("enter the existing PIV PIN")
	}
	path, err := config.pluginPath()
	if err != nil {
		return nil, err
	}
	// The age plugin API uses PATH and inherits the current environment. This
	// helper handles exactly one command, so these changes are process-local.
	if os.Setenv("PATH", filepath.Dir(path)) != nil || os.Unsetenv("AGEDEBUG") != nil {
		return nil, errors.New("cannot prepare the bundled YubiKey plugin")
	}
	hardwareIdentity, err := plugin.NewIdentity(identity.encoding, pivUI(request.PIN))
	if err != nil {
		return nil, errors.New("cannot open the configured PIV identity")
	}
	envelope, err := config.readFile(config.KeyEnvelope, maxEnvelopeBytes)
	if err != nil {
		return nil, errors.New("cannot read the encrypted vault key")
	}
	key, err := decryptKey(envelope, hardwareIdentity)
	if err != nil {
		// Plugin errors can include device identifiers and user-controlled text.
		// The provider treats this failure as a device error, with no PIN retry.
		return nil, errors.New("PIV unlock failed or was cancelled; check the key and PIN before trying again")
	}
	return key, nil
}

func pivUI(pin string) *plugin.ClientUI {
	pinRequested := false
	return &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { return nil },
		RequestValue: func(name, prompt string, secret bool) (string, error) {
			if name != "yubikey" || !secret || pinRequested || !strings.Contains(strings.ToLower(prompt), "pin") {
				return "", errors.New("unexpected or repeated authentication prompt")
			}
			pinRequested = true
			return pin, nil
		},
		Confirm: func(name, prompt, yes, no string) (bool, error) {
			return false, errors.New("this connector only uses existing PIV credentials")
		},
	}
}

func validPIN(pin string) bool {
	return len(pin) > 0 && len(pin) <= 255 && utf8.ValidString(pin) && !strings.ContainsAny(pin, "\x00\r\n")
}

func decryptKey(envelope []byte, identities ...age.Identity) ([]byte, error) {
	reader, err := age.Decrypt(bytes.NewReader(envelope), identities...)
	if err != nil {
		return nil, err
	}
	key, err := io.ReadAll(io.LimitReader(reader, KeySize+1))
	if err != nil || len(key) != KeySize {
		clear(key)
		return nil, errors.New("the key envelope must contain exactly sixty-four authenticated bytes")
	}
	return key, nil
}
