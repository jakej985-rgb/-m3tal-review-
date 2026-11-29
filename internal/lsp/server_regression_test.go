package lsp

import (
	"bufio"
	"encoding/json"
	"strings"
	"testing"
)

func TestReadMessageRejectsNegativeContentLength(t *testing.T) {
	raw := "Content-Length: -5\r\n\r\nhello"
	if _, err := readLSPMessage(bufio.NewReader(strings.NewReader(raw))); err == nil {
		t.Fatal("expected error for negative Content-Length, got nil")
	}
}

func TestHandleMessageDidCloseCleansDocument(t *testing.T) {
	s := NewLSPServer(nil, nil, t.TempDir(), "test")
	s.documents["file:///a.go"] = "package main"
	params, _ := json.Marshal(map[string]any{
		"textDocument": map[string]string{"uri": "file:///a.go"},
	})
	if err := s.handleMessage(&LSPMessage{
		JSONRPC: "2.0",
		Method:  "textDocument/didClose",
		Params:  params,
	}); err != nil {
		t.Fatal(err)
	}
	if _, exists := s.documents["file:///a.go"]; exists {
		t.Fatal("expected didClose to remove document from s.documents")
	}
}
