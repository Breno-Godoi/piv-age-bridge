// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestReadRequestRejectsExtraValuesAndOversizedInput(t *testing.T) {
	for _, input := range []string{
		`{"pin":"example","identity":"key.txt"} {"pin":"second"}`,
		"{\"pin\":\"example\",\"identity\":\"key.txt\"}\n{\"pin\":\"second\"}\n",
		`{"pin":"example","identity":"key.txt","unexpected":true}`,
		strings.Repeat("x", maximumRequestSize+1),
	} {
		if _, err := readRequest(strings.NewReader(input)); err == nil {
			t.Fatal("accepted an invalid authentication request")
		}
	}
}

func TestReadRequestAcceptsOneLine(t *testing.T) {
	request, err := readRequest(strings.NewReader("{\"pin\":\"example\",\"identity\":\"key.txt\"}\n"))
	if err != nil || request.PIN != "example" || request.Identity != "key.txt" {
		t.Fatal("valid authentication request was rejected")
	}
}

func TestInvalidCommandDoesNotWriteKeyOutput(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"delete"}, strings.NewReader(""), &output); err == nil || output.Len() != 0 {
		t.Fatal("invalid operation was accepted or wrote binary output")
	}
}
