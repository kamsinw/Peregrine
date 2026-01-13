package dns

import (
	"testing"
)

func TestEncodeName(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []byte
		wantErr  bool
	}{
		{
			name:     "simple domain",
			input:    "example.com",
			expected: []byte{0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00},
			wantErr:  false,
		},
		{
			name:     "root",
			input:    ".",
			expected: []byte{0x00},
			wantErr:  false,
		},
		{
			name:     "www subdomain",
			input:    "www.example.com",
			expected: []byte{0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00},
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := EncodeName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("EncodeName() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !equalBytes(got, tt.expected) {
				t.Errorf("EncodeName() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestDecodeName(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		offset   int
		expected string
		wantErr  bool
	}{
		{
			name:     "simple domain",
			data:     []byte{0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00},
			offset:   0,
			expected: "example.com",
			wantErr:  false,
		},
		{
			name:     "root",
			data:     []byte{0x00},
			offset:   0,
			expected: ".",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := DecodeName(tt.data, tt.offset)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeName() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.expected {
				t.Errorf("DecodeName() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestBuildQuery(t *testing.T) {
	msg := BuildQuery("example.com", TypeA)

	if msg.Header.QDCount != 1 {
		t.Errorf("Expected 1 question, got %d", msg.Header.QDCount)
	}

	if len(msg.Questions) != 1 {
		t.Errorf("Expected 1 question, got %d", len(msg.Questions))
	}

	if msg.Questions[0].Name != "example.com" {
		t.Errorf("Expected name 'example.com', got '%s'", msg.Questions[0].Name)
	}

	if msg.Questions[0].Type != TypeA {
		t.Errorf("Expected type A, got %d", msg.Questions[0].Type)
	}

	if (msg.Header.Flags & FlagRD) == 0 {
		t.Errorf("Expected RD flag to be set")
	}
}

func TestBuildAndParseMessage(t *testing.T) {
	original := BuildQuery("www.example.com", TypeA)
	original.Header.ID = 0x1234

	data, err := BuildMessage(original)
	if err != nil {
		t.Fatalf("BuildMessage() error = %v", err)
	}

	parsed, err := ParseMessage(data)
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}

	if parsed.Header.ID != original.Header.ID {
		t.Errorf("ID mismatch: got %d, want %d", parsed.Header.ID, original.Header.ID)
	}

	if len(parsed.Questions) != 1 {
		t.Errorf("Expected 1 question, got %d", len(parsed.Questions))
	}

	if parsed.Questions[0].Name != "www.example.com" {
		t.Errorf("Name mismatch: got %s, want www.example.com", parsed.Questions[0].Name)
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
