// SPDX-License-Identifier: MIT
package bridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

var recipientPattern = regexp.MustCompile(`\bage1tagpq1[0-9a-z]+\b`)

type enrolledIdentity struct {
	name      string
	encoding  string
	recipient string
}

func (config *Config) loadIdentity(name string) (*enrolledIdentity, error) {
	allowed := false
	for _, configured := range config.Identities {
		allowed = allowed || name == configured
	}
	if !allowed {
		return nil, errors.New("the selected identity is not configured for this bridge")
	}
	contents, err := config.readFile(name, maxIdentityBytes)
	if err != nil {
		return nil, errors.New("cannot read a configured PIV identity")
	}
	identity := &enrolledIdentity{name: name}
	recipients := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(contents))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			for _, match := range recipientPattern.FindAllString(line, -1) {
				recipients[match] = true
			}
			continue
		}
		if identity.encoding != "" || !strings.HasPrefix(line, "AGE-PLUGIN-YUBIKEY-1") {
			return nil, errors.New("expected one hardware PIV identity per file")
		}
		kind, _, err := plugin.ParseIdentity(line)
		if err != nil || kind != "yubikey" {
			return nil, errors.New("the PIV identity encoding is invalid")
		}
		identity.encoding = line
	}
	if scanner.Err() != nil || identity.encoding == "" || len(recipients) != 1 {
		return nil, errors.New("the PIV identity must include one matching TagPQ recipient")
	}
	for recipient := range recipients {
		if _, err := tag.ParseHybridRecipient(recipient); err != nil {
			return nil, errors.New("the PIV public recipient is invalid")
		}
		identity.recipient = recipient
	}
	return identity, nil
}

// ProbeResult deliberately excludes serial numbers and all secret material.
type ProbeResult struct {
	Available bool   `json:"available"`
	Label     string `json:"label"`
	Identity  string `json:"identity"`
}

// Probe reads public recipients from connected tokens and selects one enrolled key.
func (config *Config) Probe() (ProbeResult, error) {
	result := ProbeResult{Label: "Connected PIV key"}
	path, err := config.pluginPath()
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, path, "--list")
	command.Env = pluginEnvironment(filepath.Dir(path))
	command.Stdin = nil
	command.Stderr = io.Discard
	output := &limitedBuffer{maximum: 128 * 1024}
	command.Stdout = output
	command.WaitDelay = 2 * time.Second
	hideCommand(command)
	if err := command.Run(); err != nil {
		return result, errors.New("cannot inspect the connected PIV keys")
	}
	connected := make(map[string]bool)
	for _, line := range strings.Split(output.String(), "\n") {
		value := strings.TrimSpace(line)
		if recipientPattern.FindString(value) == value && value != "" {
			connected[value] = true
		}
	}
	return config.selectConnected(connected)
}

func (config *Config) selectConnected(connected map[string]bool) (ProbeResult, error) {
	result := ProbeResult{Label: "Connected PIV key"}
	for _, name := range config.Identities {
		identity, err := config.loadIdentity(name)
		if err != nil {
			return result, err
		}
		if !result.Available && connected[identity.recipient] {
			result.Available = true
			result.Identity = name
			result.Label = identityLabel(name)
		}
	}
	return result, nil
}

func identityLabel(filename string) string {
	normalized, _ := relativePath(filename)
	base := filepath.Base(normalized)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	label := make([]rune, 0, 32)
	for _, character := range base {
		if len(label) == 32 {
			break
		}
		if unicode.IsLetter(character) || unicode.IsDigit(character) || strings.ContainsRune("-_.", character) {
			label = append(label, character)
		}
	}
	if len(label) == 0 {
		return "Connected PIV key"
	}
	return "PIV " + string(label)
}

// Restrict subprocess lookup to the bundled plugin directory. AGEDEBUG must not
// expose plugin messages containing the PIN or the recovered file key.
func pluginEnvironment(directory string) []string {
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(key, "PATH") && !strings.EqualFold(key, "AGEDEBUG") {
			environment = append(environment, entry)
		}
	}
	return append(environment, "PATH="+directory)
}

type limitedBuffer struct {
	bytes.Buffer
	maximum int
}

func (buffer *limitedBuffer) Write(data []byte) (int, error) {
	if len(data) > buffer.maximum-buffer.Len() {
		return 0, errors.New("plugin output exceeded its permitted size")
	}
	return buffer.Buffer.Write(data)
}
