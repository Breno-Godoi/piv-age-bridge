// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Breno-Godoi/piv-age-bridge/helper/internal/bridge"
)

const maximumRequestSize = 8192

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "piv-age-helper:", err)
		os.Exit(1)
	}
}

func run(arguments []string, input io.Reader, output io.Writer) error {
	if len(arguments) < 1 {
		return errors.New("use probe, unlock, or seal with --config")
	}
	operation := arguments[0]
	if operation != "probe" && operation != "unlock" && operation != "seal" {
		return errors.New("unknown helper operation")
	}
	flags := flag.NewFlagSet("piv-age-helper", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	filename := flags.String("config", "", "bridge configuration file")
	if flags.Parse(arguments[1:]) != nil || *filename == "" || flags.NArg() != 0 {
		return errors.New("supply only the bridge configuration path")
	}
	config, err := bridge.LoadConfig(*filename)
	if err != nil {
		return err
	}
	defer config.Close()
	switch operation {
	case "probe":
		result, err := config.Probe()
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	case "seal":
		return config.Seal()
	case "unlock":
		request, err := readRequest(input)
		if err != nil {
			return err
		}
		key, err := config.Unlock(request)
		if err != nil {
			return err
		}
		defer clear(key)
		count, err := output.Write(key)
		if err != nil || count != len(key) {
			return errors.New("cannot pass the recovered key to the vault engine")
		}
	}
	return nil
}

func readRequest(input io.Reader) (bridge.UnlockRequest, error) {
	line, err := io.ReadAll(io.LimitReader(input, maximumRequestSize+1))
	defer clear(line)
	if err != nil || len(line) == 0 || len(line) > maximumRequestSize || bytes.Count(bytes.TrimSpace(line), []byte{'\n'}) > 0 {
		return bridge.UnlockRequest{}, errors.New("invalid authentication request")
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var request bridge.UnlockRequest
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		return bridge.UnlockRequest{}, errors.New("invalid authentication request")
	}
	return request, nil
}
