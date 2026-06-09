package aescrypt

import (
	"bytes"
	"strings"
	"testing"
)

// TEST HELPERS
var (
	key16 = []byte("1234567890123456")                 // AES-128
	key24 = []byte("123456789012345678901234")         // AES-192
	key32 = []byte("12345678901234567890123456789012") // AES-256
	iv16  = []byte("abcdefghijklmnop")                 // 16 bytes IV
)

func mustNew(t *testing.T, key []byte) *AESCipher {
	t.Helper()
	c, err := New(key)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	return c
}

// NEW / KEY VALIDATION
func TestNew_ValidKeys(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{"AES-128 (16 bytes)", key16},
		{"AES-192 (24 bytes)", key24},
		{"AES-256 (32 bytes)", key32},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := New(tt.key)
			if err != nil {
				t.Errorf("New() unexpected error: %v", err)
			}
			if c == nil {
				t.Error("New() returned nil cipher")
			}
		})
	}
}

func TestNew_InvalidKeys(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{"empty key", []byte{}},
		{"too short (8 bytes)", []byte("12345678")},
		{"too long (33 bytes)", []byte("123456789012345678901234567890123")},
		{"almost valid (15 bytes)", []byte("123456789012345")},
		{"almost valid (17 bytes)", []byte("12345678901234567")},
		{"nil key", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := New(tt.key)
			if err == nil {
				t.Error("New() expected error but got nil")
			}
			if c != nil {
				t.Error("New() expected nil cipher on error")
			}
			if err != ErrInvalidKeySize {
				t.Errorf("New() expected ErrInvalidKeySize, got: %v", err)
			}
		})
	}
}

// ENCRYPT / DECRYPT
func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	tests := []struct {
		name      string
		key       []byte
		plaintext string
	}{
		{"AES-128 short text", key16, "hello world"},
		{"AES-192 short text", key24, "hello world"},
		{"AES-256 short text", key32, "hello world"},
		{"empty string", key16, ""},
		{"exactly one block (16 bytes)", key16, "1234567890123456"},
		{"exactly two blocks (32 bytes)", key16, "12345678901234561234567890123456"},
		{"unicode text", key16, "こんにちは世界"},
		{"long text", key16, strings.Repeat("abcdefgh", 100)},
		{"special characters", key16, "!@#$%^&*()_+-=[]{}|;':\",./<>?"},
		{"newlines and tabs", key16, "line1\nline2\ttabbed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustNew(t, tt.key)

			encrypted, err := c.Encrypt([]byte(tt.plaintext))
			if err != nil {
				t.Fatalf("Encrypt() unexpected error: %v", err)
			}
			if encrypted == "" {
				t.Fatal("Encrypt() returned empty string")
			}

			decrypted, err := c.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt() unexpected error: %v", err)
			}
			if decrypted != tt.plaintext {
				t.Errorf("Decrypt() = %q, want %q", decrypted, tt.plaintext)
			}
		})
	}
}

func TestEncrypt_ProducesRandomIV(t *testing.T) {
	c := mustNew(t, key16)
	plaintext := []byte("same plaintext")

	enc1, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	enc2, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	// Same plaintext should produce different ciphertext due to random IV
	if enc1 == enc2 {
		t.Error("Encrypt() produced identical output for same plaintext (IV not random)")
	}
}

func TestEncrypt_OutputContainsIVPrefix(t *testing.T) {
	c := mustNew(t, key16)

	enc, err := c.Encrypt([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}

	// Output hex length must be at least 2*blockSize (IV) + 2*blockSize (min 1 block ciphertext)
	if len(enc) < 64 { // 32 hex chars IV + 32 hex chars ciphertext minimum
		t.Errorf("Encrypt() output too short: %d chars", len(enc))
	}
}

// ENCRYPT WITH IV / DECRYPT WITH IV
func TestEncryptWithIV_DecryptWithIV_RoundTrip(t *testing.T) {
	tests := []struct {
		name      string
		key       []byte
		plaintext string
	}{
		{"AES-128", key16, "hello world"},
		{"AES-192", key24, "hello world"},
		{"AES-256", key32, "hello world"},
		{"empty string", key16, ""},
		{"exactly one block", key16, "1234567890123456"},
		{"multi block", key16, strings.Repeat("x", 64)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustNew(t, tt.key)

			encrypted, err := c.EncryptWithIV(iv16, []byte(tt.plaintext))
			if err != nil {
				t.Fatalf("EncryptWithIV() unexpected error: %v", err)
			}

			decrypted, err := c.DecryptWithIV(iv16, encrypted)
			if err != nil {
				t.Fatalf("DecryptWithIV() unexpected error: %v", err)
			}
			if decrypted != tt.plaintext {
				t.Errorf("DecryptWithIV() = %q, want %q", decrypted, tt.plaintext)
			}
		})
	}
}

func TestEncryptWithIV_Deterministic(t *testing.T) {
	c := mustNew(t, key16)
	plaintext := []byte("deterministic test")

	enc1, _ := c.EncryptWithIV(iv16, plaintext)
	enc2, _ := c.EncryptWithIV(iv16, plaintext)

	// Same IV + same plaintext = same ciphertext
	if enc1 != enc2 {
		t.Error("EncryptWithIV() should be deterministic with same IV")
	}
}

func TestEncryptWithIV_InvalidIV(t *testing.T) {
	c := mustNew(t, key16)

	tests := []struct {
		name string
		iv   []byte
	}{
		{"IV too short", []byte("tooshort")},
		{"IV too long", []byte("thisivistoolongforuse")},
		{"empty IV", []byte{}},
		{"nil IV", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.EncryptWithIV(tt.iv, []byte("test"))
			if err == nil {
				t.Error("EncryptWithIV() expected error for invalid IV")
			}
			if err != ErrInvalidIVSize {
				t.Errorf("EncryptWithIV() expected ErrInvalidIVSize, got: %v", err)
			}
		})
	}
}

func TestDecryptWithIV_InvalidIV(t *testing.T) {
	c := mustNew(t, key16)
	enc, _ := c.EncryptWithIV(iv16, []byte("test"))

	tests := []struct {
		name string
		iv   []byte
	}{
		{"IV too short", []byte("tooshort")},
		{"IV too long", []byte("thisivistoolongforuse")},
		{"empty IV", []byte{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.DecryptWithIV(tt.iv, enc)
			if err == nil {
				t.Error("DecryptWithIV() expected error for invalid IV")
			}
			if err != ErrInvalidIVSize {
				t.Errorf("DecryptWithIV() expected ErrInvalidIVSize, got: %v", err)
			}
		})
	}
}

// DECRYPT ERROR CASES
func TestDecrypt_InvalidHex(t *testing.T) {
	c := mustNew(t, key16)

	_, err := c.Decrypt("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")
	if err == nil {
		t.Error("Decrypt() expected error for invalid hex")
	}
}

func TestDecrypt_OddLengthHex(t *testing.T) {
	c := mustNew(t, key16)

	_, err := c.Decrypt("abc")
	if err == nil {
		t.Error("Decrypt() expected error for odd-length hex")
	}
	if err != ErrInvalidHexLength {
		t.Errorf("Decrypt() expected ErrInvalidHexLength, got: %v", err)
	}
}

func TestDecrypt_TooShort(t *testing.T) {
	c := mustNew(t, key16)

	// Valid hex but too short (less than 2 blocks = IV + 1 block minimum)
	_, err := c.Decrypt("aabbccdd")
	if err == nil {
		t.Error("Decrypt() expected error for too-short ciphertext")
	}
	if err != ErrCiphertextTooShort {
		t.Errorf("Decrypt() expected ErrCiphertextTooShort, got: %v", err)
	}
}

func TestDecrypt_NotMultipleOfBlockSize(t *testing.T) {
	c := mustNew(t, key16)

	// It takes at least 2*blockSize bytes to pass ErrCiphertextTooShort
	// IV = 16 bytes (32 hex) + data must be >= 16 bytes but not a multiple of 16
	// Use 16 bytes IV + 20 bytes data (not a multiple of 16)
	iv := strings.Repeat("aa", 16)   // 32 hex = 16 bytes IV
	data := strings.Repeat("bb", 20) // 40 hex = 20 bytes (not a multiple of 16)
	_, err := c.Decrypt(iv + data)
	if err == nil {
		t.Error("Decrypt() expected error for non-multiple block size")
	}
	if err != ErrCiphertextNotMultiple {
		t.Errorf("Decrypt() expected ErrCiphertextNotMultiple, got: %v", err)
	}
}

func TestDecryptWithIV_InvalidHex(t *testing.T) {
	c := mustNew(t, key16)

	_, err := c.DecryptWithIV(iv16, "ZZZZZZZZZZZZZZZZ")
	if err == nil {
		t.Error("DecryptWithIV() expected error for invalid hex")
	}
}

func TestDecryptWithIV_NotMultipleOfBlockSize(t *testing.T) {
	c := mustNew(t, key16)

	// 5 bytes = not multiple of 16
	_, err := c.DecryptWithIV(iv16, strings.Repeat("aa", 5))
	if err == nil {
		t.Error("DecryptWithIV() expected error for non-multiple block size")
	}
	if err != ErrCiphertextNotMultiple {
		t.Errorf("DecryptWithIV() expected ErrCiphertextNotMultiple, got: %v", err)
	}
}

func TestDecrypt_WrongKey(t *testing.T) {
	c1 := mustNew(t, key16)
	c2 := mustNew(t, []byte("6543210987654321")) // different key

	enc, err := c1.Encrypt([]byte("secret message"))
	if err != nil {
		t.Fatal(err)
	}

	// Decrypt with wrong key should fail (bad padding)
	_, err = c2.Decrypt(enc)
	if err == nil {
		t.Error("Decrypt() expected error when using wrong key")
	}
}

// CROSS-COMPATIBILITY: Encrypt → ExtractIVAndCiphertext → DecryptWithIV
func TestExtractIVAndCiphertext_ThenDecryptWithIV(t *testing.T) {
	c := mustNew(t, key16)
	plaintext := "cross compatibility test"

	enc, err := c.Encrypt([]byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}

	iv, ct, err := c.ExtractIVAndCiphertext(enc)
	if err != nil {
		t.Fatalf("ExtractIVAndCiphertext() unexpected error: %v", err)
	}
	if len(iv) != 16 {
		t.Errorf("ExtractIVAndCiphertext() IV length = %d, want 16", len(iv))
	}
	if ct == "" {
		t.Error("ExtractIVAndCiphertext() ciphertext is empty")
	}

	decrypted, err := c.DecryptWithIV(iv, ct)
	if err != nil {
		t.Fatalf("DecryptWithIV() unexpected error: %v", err)
	}
	if decrypted != plaintext {
		t.Errorf("DecryptWithIV() = %q, want %q", decrypted, plaintext)
	}
}

func TestExtractIVAndCiphertext_InvalidHex(t *testing.T) {
	c := mustNew(t, key16)

	_, _, err := c.ExtractIVAndCiphertext("ZZZZ")
	if err == nil {
		t.Error("ExtractIVAndCiphertext() expected error for invalid hex")
	}
}

func TestExtractIVAndCiphertext_TooShort(t *testing.T) {
	c := mustNew(t, key16)

	// Less than 16 bytes after decode
	_, _, err := c.ExtractIVAndCiphertext("aabbccdd")
	if err == nil {
		t.Error("ExtractIVAndCiphertext() expected error for too-short input")
	}
	if err != ErrCiphertextTooShort {
		t.Errorf("ExtractIVAndCiphertext() expected ErrCiphertextTooShort, got: %v", err)
	}
}

// CROSS-COMPATIBILITY: EncryptWithIV → PrependIV → Decrypt
func TestPrependIV_ThenDecrypt(t *testing.T) {
	c := mustNew(t, key16)
	plaintext := "prepend iv test"

	enc, err := c.EncryptWithIV(iv16, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}

	combined, err := c.PrependIV(iv16, enc)
	if err != nil {
		t.Fatalf("PrependIV() unexpected error: %v", err)
	}

	decrypted, err := c.Decrypt(combined)
	if err != nil {
		t.Fatalf("Decrypt() unexpected error: %v", err)
	}
	if decrypted != plaintext {
		t.Errorf("Decrypt() = %q, want %q", decrypted, plaintext)
	}
}

func TestPrependIV_InvalidIV(t *testing.T) {
	c := mustNew(t, key16)
	enc, _ := c.EncryptWithIV(iv16, []byte("test"))

	tests := []struct {
		name string
		iv   []byte
	}{
		{"too short", []byte("short")},
		{"too long", []byte("toolongtobeavalidiv!")},
		{"empty", []byte{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.PrependIV(tt.iv, enc)
			if err == nil {
				t.Error("PrependIV() expected error for invalid IV")
			}
			if err != ErrInvalidIVSize {
				t.Errorf("PrependIV() expected ErrInvalidIVSize, got: %v", err)
			}
		})
	}
}

func TestPrependIV_InvalidHex(t *testing.T) {
	c := mustNew(t, key16)

	_, err := c.PrependIV(iv16, "ZZZZ")
	if err == nil {
		t.Error("PrependIV() expected error for invalid hex ciphertext")
	}
}

func TestPrependIV_DoesNotMutateIV(t *testing.T) {
	c := mustNew(t, key16)
	enc, _ := c.EncryptWithIV(iv16, []byte("test"))

	ivCopy := make([]byte, len(iv16))
	copy(ivCopy, iv16)

	_, err := c.PrependIV(ivCopy, enc)
	if err != nil {
		t.Fatal(err)
	}

	// Ensure original IV slice was not mutated
	if !bytes.Equal(ivCopy, iv16) {
		t.Error("PrependIV() mutated the original IV slice")
	}
}

// HELPER FUNCTIONS
func TestBytesToHex_HexToBytes_RoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{"empty", []byte{}},
		{"single byte", []byte{0xFF}},
		{"all zeros", make([]byte, 16)},
		{"random-like", []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hex := BytesToHex(tt.input)
			back, err := HexToBytes(hex)
			if err != nil {
				t.Fatalf("HexToBytes() unexpected error: %v", err)
			}
			if !bytes.Equal(back, tt.input) {
				t.Errorf("RoundTrip mismatch: got %v, want %v", back, tt.input)
			}
		})
	}
}

func TestHexToBytes_InvalidInput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		err   error
	}{
		{"odd length", "abc", ErrInvalidHexLength},
		{"invalid chars", "ZZ", nil}, // will return hex.DecodeString error (not ErrInvalidHexLength)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := HexToBytes(tt.input)
			if err == nil {
				t.Error("HexToBytes() expected error")
			}
			if tt.err != nil && err != tt.err {
				t.Errorf("HexToBytes() error = %v, want %v", err, tt.err)
			}
		})
	}
}

// PKCS7 PADDING (INTERNAL — tested via Encrypt/Decrypt)
func TestPKCS7_PaddingBoundaries(t *testing.T) {
	c := mustNew(t, key16)

	// Test lengths that hit every padding case (1–16 bytes padding)
	for length := 0; length <= 32; length++ {
		plaintext := strings.Repeat("a", length)
		t.Run("", func(t *testing.T) {
			enc, err := c.Encrypt([]byte(plaintext))
			if err != nil {
				t.Fatalf("Encrypt() length=%d error: %v", length, err)
			}
			dec, err := c.Decrypt(enc)
			if err != nil {
				t.Fatalf("Decrypt() length=%d error: %v", length, err)
			}
			if dec != plaintext {
				t.Errorf("length=%d: got %q, want %q", length, dec, plaintext)
			}
		})
	}
}

// FULL FLOW INTEGRATION
func TestFullFlow_AllCombinations(t *testing.T) {
	c := mustNew(t, key32)
	plaintext := "integration test payload"

	// Flow 1: Encrypt → Decrypt
	t.Run("Encrypt→Decrypt", func(t *testing.T) {
		enc, _ := c.Encrypt([]byte(plaintext))
		dec, err := c.Decrypt(enc)
		if err != nil || dec != plaintext {
			t.Errorf("Flow 1 failed: err=%v, dec=%q", err, dec)
		}
	})

	// Flow 2: EncryptWithIV → DecryptWithIV
	t.Run("EncryptWithIV→DecryptWithIV", func(t *testing.T) {
		enc, _ := c.EncryptWithIV(iv16, []byte(plaintext))
		dec, err := c.DecryptWithIV(iv16, enc)
		if err != nil || dec != plaintext {
			t.Errorf("Flow 2 failed: err=%v, dec=%q", err, dec)
		}
	})

	// Flow 3: Encrypt → ExtractIVAndCiphertext → DecryptWithIV
	t.Run("Encrypt→Extract→DecryptWithIV", func(t *testing.T) {
		enc, _ := c.Encrypt([]byte(plaintext))
		iv, ct, _ := c.ExtractIVAndCiphertext(enc)
		dec, err := c.DecryptWithIV(iv, ct)
		if err != nil || dec != plaintext {
			t.Errorf("Flow 3 failed: err=%v, dec=%q", err, dec)
		}
	})

	// Flow 4: EncryptWithIV → PrependIV → Decrypt
	t.Run("EncryptWithIV→PrependIV→Decrypt", func(t *testing.T) {
		enc, _ := c.EncryptWithIV(iv16, []byte(plaintext))
		combined, _ := c.PrependIV(iv16, enc)
		dec, err := c.Decrypt(combined)
		if err != nil || dec != plaintext {
			t.Errorf("Flow 4 failed: err=%v, dec=%q", err, dec)
		}
	})
}
