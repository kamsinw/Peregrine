package transport

import (
	"testing"
	"time"
)

func TestNewUDPTransport(t *testing.T) {
	transport, err := NewUDPTransport()
	if err != nil {
		t.Fatalf("NewUDPTransport() error = %v", err)
	}
	defer transport.Close()

	if transport.conn == nil {
		t.Error("Expected connection to be initialized")
	}
}

func TestSendQuery(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	transport, err := NewUDPTransport()
	if err != nil {
		t.Fatalf("NewUDPTransport() error = %v", err)
	}
	defer transport.Close()

	query := []byte{
		0x12, 0x34,
		0x01, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
		0x03, 0x63, 0x6f, 0x6d,
		0x00,
		0x00, 0x01,
		0x00, 0x01,
	}

	response, err := transport.SendQuery("8.8.8.8", 53, query, 5*time.Second)
	if err != nil {
		t.Fatalf("SendQuery() error = %v", err)
	}

	if len(response) < 12 {
		t.Errorf("Response too short: %d bytes", len(response))
	}

	if (response[2] & 0x80) == 0 {
		t.Error("Expected response flag (QR) to be set")
	}
}
