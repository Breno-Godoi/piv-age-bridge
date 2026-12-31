// SPDX-License-Identifier: MIT
package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	maxConfigBytes   = 32 * 1024
	maxIdentityBytes = 16 * 1024
	maxEnvelopeBytes = 1024 * 1024
	maxIdentities    = 32
)

// Config describes one portable bridge. Every path is relative to this file.
type Config struct {
	SchemaVersion int      `json:"schema_version"`
	KeyEnvelope   string   `json:"key_envelope"`
	Identities    []string `json:"identities"`
	Volume        string   `json:"volume,omitempty"`
	VolumeLabel   string   `json:"volume_label,omitempty"`
	VolumeIcon    string   `json:"volume_icon,omitempty"`
	VeraCrypt     string   `json:"veracrypt,omitempty"`
	Plugin        string   `json:"plugin,omitempty"`

	directory string
	root      *os.Root
}

// LoadConfig validates paths before opening any identity or executable.
func LoadConfig(filename string) (*Config, error) {
	absolute, err := filepath.Abs(filename)
	if err != nil {
		return nil, errors.New("cannot resolve the bridge configuration")
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, errors.New("cannot open the bridge configuration")
	}
	directory := filepath.Dir(absolute)
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errors.New("cannot open the bridge directory")
	}
	config := &Config{directory: directory, root: root}
	contents, err := config.readFile(filepath.Base(absolute), maxConfigBytes)
	if err != nil {
		root.Close()
		return nil, errors.New("cannot read the bridge configuration")
	}
	if err := decodeJSON(contents, config); err != nil {
		root.Close()
		return nil, errors.New("invalid bridge configuration")
	}
	if err := config.validate(); err != nil {
		root.Close()
		return nil, err
	}
	return config, nil
}

func (config *Config) Close() error {
	return config.root.Close()
}

func (config *Config) validate() error {
	if config.SchemaVersion != 1 {
		return errors.New("unsupported bridge configuration version")
	}
	if len(config.Identities) == 0 || len(config.Identities) > maxIdentities {
		return errors.New("configure between one and thirty-two PIV identities")
	}
	if config.Plugin == "" {
		name := "age-plugin-yubikey"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		config.Plugin = "tools/" + runtime.GOOS + "/" + name
	}
	paths := append([]string{config.KeyEnvelope, config.Plugin}, config.Identities...)
	for _, optional := range []string{config.Volume, config.VolumeIcon, config.VeraCrypt} {
		if optional != "" {
			paths = append(paths, optional)
		}
	}
	for _, filename := range paths {
		if _, err := relativePath(filename); err != nil {
			return errors.New("bridge paths must stay inside the bridge directory")
		}
	}
	seen := make(map[string]bool)
	for _, name := range config.Identities {
		normalized, _ := relativePath(name)
		if seen[normalized] {
			return errors.New("each configured identity must be distinct")
		}
		seen[normalized] = true
	}
	return nil
}

func relativePath(filename string) (string, error) {
	// Both separators are rejected for traversal on every supported OS.
	portable := strings.ReplaceAll(filename, "\\", "/")
	clean := path.Clean(portable)
	if filename == "" || clean == "." || path.IsAbs(portable) || filepath.IsAbs(filename) ||
		strings.ContainsAny(portable, ":\x00") || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("invalid relative path")
	}
	return filepath.FromSlash(clean), nil
}

func (config *Config) readFile(filename string, maximum int64) ([]byte, error) {
	name, err := relativePath(filename)
	if err != nil {
		return nil, err
	}
	file, err := config.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return nil, errors.New("bridge file exceeds its permitted size")
	}
	return data, nil
}

func (config *Config) pluginPath() (string, error) {
	name, err := relativePath(config.Plugin)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(config.directory, name))
	if err != nil {
		return "", errors.New("the bundled YubiKey plugin is missing")
	}
	inside, err := filepath.Rel(config.directory, resolved)
	if err != nil {
		return "", errors.New("the YubiKey plugin is outside the bridge")
	}
	if _, err = relativePath(inside); err != nil {
		return "", errors.New("the YubiKey plugin is outside the bridge")
	}
	expected := "age-plugin-yubikey"
	if runtime.GOOS == "windows" {
		expected += ".exe"
	}
	if filepath.Base(resolved) != expected {
		return "", errors.New("the bundled plugin has an unexpected name")
	}
	return resolved, nil
}

func decodeJSON(contents []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("expected a single JSON value")
	}
	return nil
}
