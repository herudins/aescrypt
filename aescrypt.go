package aescrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
)

var (
	ErrInvalidKeySize        = errors.New("invalid key size: must be 16, 24, or 32 bytes")
	ErrInvalidPadding        = errors.New("invalid padding")
	ErrInvalidPaddingSize    = errors.New("invalid padding size")
	ErrInvalidPaddingContent = errors.New("invalid padding content")
	ErrCiphertextTooShort    = errors.New("ciphertext too short")
	ErrCiphertextNotMultiple = errors.New("ciphertext is not a multiple of the block size")
	ErrInvalidIVSize         = errors.New("invalid IV size: must equal AES block size (16)")
	ErrInvalidHexLength      = errors.New("invalid hex length")
)

// CIPHER OBJECT (STATELESS)
type AESCipher struct {
	block cipher.Block
}

// New creates AES cipher (supports AES-128/192/256 automatically)
// New creates and returns a new AESCipher using the provided key.
// It automatically selects the AES variant based on key length:
// 16 bytes → AES-128, 24 bytes → AES-192, 32 bytes → AES-256.
func New(key []byte) (*AESCipher, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return &AESCipher{block: block}, nil
}

// Encrypt encrypts the given plaintext using AES-CBC with a randomly generated IV.
// The plaintext is padded with PKCS7 before encryption.
// Output is a hex-encoded string in the format: IV || CIPHERTEXT.
// The embedded IV allows decryption using Decrypt without requiring the IV separately.
// Each call produces a different output even for the same plaintext due to the random IV.
func (a *AESCipher) Encrypt(plaintext []byte) (string, error) {
	blockSize := a.block.BlockSize()

	// Padding
	plaintext = pkcs7Padding(plaintext, blockSize)

	// Allocate result: IV + ciphertext
	result := make([]byte, blockSize+len(plaintext))

	iv := result[:blockSize]

	// Random IV per message
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	mode := cipher.NewCBCEncrypter(a.block, iv)
	mode.CryptBlocks(result[blockSize:], plaintext)

	return BytesToHex(result), nil
}

// EncryptWithIV encrypts the given plaintext using AES-CBC with a caller-supplied IV.
// The plaintext is padded with PKCS7 before encryption.
// Output is a hex-encoded string containing only the CIPHERTEXT (IV is not embedded).
// The caller is responsible for storing the IV separately for later decryption via DecryptWithIV.
// Use PrependIV to combine the IV with the output if compatibility with Decrypt is needed.
func (a *AESCipher) EncryptWithIV(iv, plaintext []byte) (string, error) {
	blockSize := a.block.BlockSize()

	if err := validateIV(iv, blockSize); err != nil {
		return "", err
	}

	plaintext = pkcs7Padding(plaintext, blockSize)
	result := make([]byte, len(plaintext))

	mode := cipher.NewCBCEncrypter(a.block, iv)
	mode.CryptBlocks(result, plaintext)

	return BytesToHex(result), nil
}

// Decrypt decrypts a hex-encoded ciphertext produced by Encrypt or PrependIV.
// It expects the input to be in the format: IV || CIPHERTEXT (IV embedded as the first 16 bytes).
// The IV is extracted from the ciphertext prefix and used for AES-CBC decryption.
// PKCS7 unpadding is applied after decryption.
func (a *AESCipher) Decrypt(ciphertext string) (string, error) {
	blockSize := a.block.BlockSize()

	ciphertextBytes, err := HexToBytes(ciphertext)
	if err != nil {
		return "", err
	}

	if len(ciphertextBytes) < blockSize*2 {
		return "", ErrCiphertextTooShort
	}

	iv := ciphertextBytes[:blockSize]
	data := ciphertextBytes[blockSize:]

	if len(data)%blockSize != 0 {
		return "", ErrCiphertextNotMultiple
	}

	mode := cipher.NewCBCDecrypter(a.block, iv)
	mode.CryptBlocks(data, data)

	bytesPadded, err := pkcs7Unpadding(data, blockSize)
	if err != nil {
		return "", err
	}

	return string(bytesPadded), nil
}

// DecryptWithIV decrypts a hex-encoded ciphertext using a separately provided IV.
// It expects the ciphertext to contain only the encrypted data without an IV prefix,
// as produced by EncryptWithIV.
// The caller must supply the same IV that was used during encryption.
// PKCS7 unpadding is applied after decryption.
func (a *AESCipher) DecryptWithIV(iv []byte, ciphertext string) (string, error) {
	blockSize := a.block.BlockSize()

	if err := validateIV(iv, blockSize); err != nil {
		return "", err
	}

	ciphertextBytes, err := HexToBytes(ciphertext)
	if err != nil {
		return "", err
	}

	if len(ciphertextBytes)%blockSize != 0 {
		return "", ErrCiphertextNotMultiple
	}

	mode := cipher.NewCBCDecrypter(a.block, iv)
	mode.CryptBlocks(ciphertextBytes, ciphertextBytes)

	bytesPadded, err := pkcs7Unpadding(ciphertextBytes, blockSize)
	if err != nil {
		return "", err
	}

	return string(bytesPadded), nil
}

// PrependIV combines an IV and a hex-encoded ciphertext into the IV || CIPHERTEXT format
// expected by Decrypt. It is intended to make the output of EncryptWithIV compatible
// with Decrypt, by prepending the IV to the ciphertext as the first 16 bytes.
func (a *AESCipher) PrependIV(iv []byte, ciphertext string) (string, error) {
	blockSize := a.block.BlockSize()

	if err := validateIV(iv, blockSize); err != nil {
		return "", err
	}

	ctBytes, err := HexToBytes(ciphertext)
	if err != nil {
		return "", err
	}

	// Combine: IV || CIPHERTEXT
	combined := make([]byte, len(iv)+len(ctBytes))
	copy(combined, iv)
	copy(combined[len(iv):], ctBytes)
	return BytesToHex(combined), nil
}

// ExtractIVAndCiphertext splits the output of Encrypt into its IV and ciphertext components.
// The IV is returned as a raw byte slice (16 bytes), and the ciphertext is returned
// as a hex-encoded string without the IV prefix.
// This allows the output of Encrypt to be used with DecryptWithIV.
func (a *AESCipher) ExtractIVAndCiphertext(encrypted string) (iv []byte, ciphertext string, err error) {
	blockSize := a.block.BlockSize()

	raw, err := HexToBytes(encrypted)
	if err != nil {
		return nil, "", err
	}

	if len(raw) < blockSize {
		return nil, "", ErrCiphertextTooShort
	}

	iv = raw[:blockSize]
	ciphertext = BytesToHex(raw[blockSize:])
	return iv, ciphertext, nil
}

// pkcs7Padding appends PKCS7 padding to data so its length becomes a multiple of blockSize.
// The padding byte value equals the number of bytes added (1–blockSize).
// If the data length is already a multiple of blockSize, a full block of padding is appended.
func pkcs7Padding(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	pad := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, pad...)
}

// pkcs7Unpadding removes PKCS7 padding from data after decryption.
// It validates the padding using a constant-time comparison to prevent padding oracle attacks.
func pkcs7Unpadding(data []byte, blockSize int) ([]byte, error) {
	length := len(data)
	if length == 0 {
		return nil, ErrInvalidPaddingSize
	}

	padding := int(data[length-1])

	if padding == 0 || padding > blockSize || padding > length {
		return nil, ErrInvalidPadding
	}

	// constant-time padding verification
	var invalid byte
	for i := 0; i < padding; i++ {
		invalid |= data[length-1-i] ^ byte(padding)
	}

	if subtle.ConstantTimeByteEq(invalid, 0) != 1 {
		return nil, ErrInvalidPaddingContent
	}

	return data[:length-padding], nil
}

// validateKey checks that the key length is valid for AES (16, 24, or 32 bytes).
func validateKey(key []byte) error {
	switch len(key) {
	case 16, 24, 32:
		return nil
	default:
		return ErrInvalidKeySize
	}
}

// validateIV checks that the IV length matches the AES block size.
func validateIV(iv []byte, blockSize int) error {
	if len(iv) != blockSize {
		return ErrInvalidIVSize
	}
	return nil
}

// BytesToHex encodes a byte slice to a lowercase hexadecimal string.
func BytesToHex(src []byte) string {
	dst := make([]byte, hex.EncodedLen(len(src)))
	hex.Encode(dst, src)
	return string(dst)
}

// HexToBytes decodes a hexadecimal string into a byte slice.
func HexToBytes(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, ErrInvalidHexLength
	}
	return hex.DecodeString(s)
}
