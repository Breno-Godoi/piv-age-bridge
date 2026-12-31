// SPDX-License-Identifier: MIT
package bridge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

func testConfig(t *testing.T, directory string, change func(*Config)) *Config {
	t.Helper()
	config := Config{
		SchemaVersion: 1,
		KeyEnvelope:   "vault-key.age",
		Identities:    []string{"identity-1.txt"},
		Volume:        "vault.hc",
		VeraCrypt:     "tools/windows/VeraCrypt.exe",
	}
	if change != nil {
		change(&config)
	}
	contents, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, "bridge.json")
	if err := os.WriteFile(filename, contents, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(filename)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { loaded.Close() })
	return loaded
}

func TestConfigRejectsEscapingPaths(t *testing.T) {
	for _, value := range []string{"../secret", `..\secret`, "/secret", `C:\secret`, `\\server\share`, "file:stream", ""} {
		t.Run(value, func(t *testing.T) {
			directory := t.TempDir()
			config := Config{SchemaVersion: 1, KeyEnvelope: value, Identities: []string{"key.txt"}, Volume: "vault.hc", VeraCrypt: "tools/veracrypt"}
			contents, _ := json.Marshal(config)
			filename := filepath.Join(directory, "bridge.json")
			if err := os.WriteFile(filename, contents, 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadConfig(filename)
			if loaded != nil {
				loaded.Close()
			}
			if err == nil {
				t.Fatal("configuration accepted an escaping or invalid path")
			}
		})
	}
}

func TestConfigAcceptsGenericConsumerWithoutVeraCrypt(t *testing.T) {
	config := testConfig(t, t.TempDir(), func(config *Config) {
		config.Volume = ""
		config.VeraCrypt = ""
	})
	if config.KeyEnvelope != "vault-key.age" || len(config.Identities) != 1 {
		t.Fatal("generic consumer configuration was not preserved")
	}
}

func TestOptionalConsumerPathsRemainConfined(t *testing.T) {
	for _, field := range []string{"volume", "volume_icon", "veracrypt"} {
		t.Run(field, func(t *testing.T) {
			directory := t.TempDir()
			contents := `{"schema_version":1,"key_envelope":"vault-key.age","identities":["identity-1.txt"],"` + field + `":"../outside"}`
			filename := filepath.Join(directory, "bridge.json")
			if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadConfig(filename)
			if loaded != nil {
				loaded.Close()
			}
			if err == nil {
				t.Fatal("an optional consumer path escaped the bridge directory")
			}
		})
	}
}

func TestIdentityCannotFollowSymlinkOutsideBridge(t *testing.T) {
	config := testConfig(t, t.TempDir(), nil)
	outside := filepath.Join(t.TempDir(), "external.txt")
	if err := os.WriteFile(outside, []byte("outside bridge"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(config.directory, "identity-1.txt")); err != nil {
		t.Skip("host does not permit creating a test symlink")
	}
	if _, err := config.readFile("identity-1.txt", maxIdentityBytes); err == nil {
		t.Fatal("identity read escaped the bridge root")
	}
}

func TestUnlockRejectsUnconfiguredIdentityBeforeHardwareAccess(t *testing.T) {
	config := testConfig(t, t.TempDir(), nil)
	key, err := config.Unlock(UnlockRequest{PIN: "test-only-pin", Identity: "another.txt"})
	if err == nil || len(key) != 0 || strings.Contains(err.Error(), "test-only-pin") {
		t.Fatal("unconfigured identity was accepted or the request PIN was disclosed")
	}
}

func TestPIVPromptUsesPINAtMostOnce(t *testing.T) {
	ui := pivUI("test-only-pin")
	if _, err := ui.RequestValue("yubikey", "Enter PIN", false); err == nil {
		t.Fatal("PIN was returned for a public request")
	}
	value, err := ui.RequestValue("yubikey", "Enter PIN", true)
	if err != nil || value != "test-only-pin" {
		t.Fatal("first secret PIN request failed")
	}
	if _, err := ui.RequestValue("yubikey", "Enter PIN", true); err == nil {
		t.Fatal("PIN was automatically supplied a second time")
	}
	if _, err := ui.Confirm("yubikey", "change settings", "yes", "no"); err == nil {
		t.Fatal("a key modification confirmation was accepted")
	}
}

func TestPluginEnvironmentDisablesSecretDebugOutput(t *testing.T) {
	t.Setenv("AGEDEBUG", "plugin")
	t.Setenv("PATH", "untrusted-search-path")
	environment := pluginEnvironment("bundled-plugins")
	for _, entry := range environment {
		key, value, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "AGEDEBUG") {
			t.Fatal("secret-bearing plugin debugging survived")
		}
		if strings.EqualFold(key, "PATH") && value != "bundled-plugins" {
			t.Fatal("external executable search path survived")
		}
	}
}

func encryptedFixture(t *testing.T, plaintext []byte) ([]byte, *age.HybridIdentity) {
	t.Helper()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var contents bytes.Buffer
	writer, err := age.Encrypt(&contents, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return contents.Bytes(), identity
}

func TestDecryptRequiresExactly64AuthenticatedBytes(t *testing.T) {
	for _, size := range []int{0, 63, 64, 65, 4096} {
		envelope, identity := encryptedFixture(t, bytes.Repeat([]byte{0x47}, size))
		key, err := decryptKey(envelope, identity)
		if size == 64 {
			if err != nil || !bytes.Equal(key, bytes.Repeat([]byte{0x47}, size)) {
				t.Fatal("valid key did not decrypt correctly")
			}
		} else if err == nil || len(key) != 0 {
			t.Fatalf("accepted key with %d bytes", size)
		}
		clear(key)
	}
}

func TestDecryptRejectsWrongKeyAndCorruption(t *testing.T) {
	envelope, identity := encryptedFixture(t, make([]byte, 64))
	wrong, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if key, err := decryptKey(envelope, wrong); err == nil || len(key) != 0 {
		t.Fatal("wrong identity released key bytes")
	}
	envelope[len(envelope)-1] ^= 1
	if key, err := decryptKey(envelope, identity); err == nil || len(key) != 0 {
		t.Fatal("corrupt envelope released key bytes")
	}
}

func testPIVStub(t *testing.T, directory, filename string) string {
	t.Helper()
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	public := append(kem.EncapsulationKey().Bytes(), ec.PublicKey().Bytes()...)
	recipient, err := tag.NewHybridRecipient(public)
	if err != nil {
		t.Fatal(err)
	}
	stub := "# Recipient: " + recipient.String() + "\n" + plugin.EncodeIdentity("yubikey", []byte("test-only-hardware-stub")) + "\n"
	if err := os.WriteFile(filepath.Join(directory, filename), []byte(stub), 0600); err != nil {
		t.Fatal(err)
	}
	return recipient.String()
}

func TestConnectedKeySelectionUsesConfiguredOrder(t *testing.T) {
	directory := t.TempDir()
	config := testConfig(t, directory, func(config *Config) {
		config.Identities = []string{"identity-1.txt", "identity-2.txt", "identity-3.txt"}
	})
	recipients := make([]string, len(config.Identities))
	for index, name := range config.Identities {
		recipients[index] = testPIVStub(t, directory, name)
	}
	connected := map[string]bool{recipients[1]: true, recipients[2]: true}
	result, err := config.selectConnected(connected)
	if err != nil || !result.Available || result.Identity != "identity-2.txt" || result.Label != "PIV identity-2" {
		t.Fatal("multiple connected keys did not select the first configured match")
	}
	config.Identities = []string{"identity-3.txt", "identity-2.txt", "identity-1.txt"}
	result, err = config.selectConnected(connected)
	if err != nil || result.Identity != "identity-3.txt" {
		t.Fatal("changing configured order did not change the selected key")
	}
	// A matching key must not conceal a malformed descriptor later in the list.
	if err := os.WriteFile(filepath.Join(directory, "identity-1.txt"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.selectConnected(connected); err == nil {
		t.Fatal("a later invalid identity was silently ignored")
	}
}

func TestIdentityLabelRejectsControlCharactersAndDirectoryNames(t *testing.T) {
	if label := identityLabel("private-folder/identity-1\r\n.txt"); label != "PIV identity-1" {
		t.Fatal("identity label included a directory or control character")
	}
}

func TestSealIncludesThreeRecipientsAndPreservesExistingEnvelope(t *testing.T) {
	directory := t.TempDir()
	config := testConfig(t, directory, func(config *Config) {
		config.Identities = []string{"identity-1.txt", "identity-2.txt", "identity-3.txt"}
	})
	for _, name := range config.Identities {
		testPIVStub(t, directory, name)
	}
	if err := config.Seal(); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, config.KeyEnvelope)
	first, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(first, []byte("-> mlkem768p256tagv2 ")) != 3 {
		t.Fatal("the envelope did not contain all three recipients")
	}
	if config.Seal() == nil {
		t.Fatal("seal overwrote an existing envelope")
	}
	second, _ := os.ReadFile(filename)
	if !bytes.Equal(first, second) {
		t.Fatal("the existing envelope changed")
	}
}
