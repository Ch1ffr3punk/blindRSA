package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

const (
	pubKeyFile   = "issuer_public.pem"
	stateFile    = "client_state.txt"
	requestFile  = "blinded_request.txt"
	responseFile = "blinded_sig.txt"
	tokenFile    = "token.txt"
	messageFile  = "message.txt"
)

var defaultMessage = []byte("authorized-client-token")

func main() {
	if _, err := os.Stat(tokenFile); err == nil {
		fmt.Println(tokenFile + " already exists - reusing it. Delete it to request a new one.")
		return
	}

	pk, err := loadPublicKey(pubKeyFile)
	if err != nil {
		log.Fatal(err)
	}

	client, err := blindrsa.NewClient(blindrsa.SHA384PSSRandomized, pk)
	if err != nil {
		log.Fatal(err)
	}

	var seed, message []byte
	finalizeMode := false

	if _, err := os.Stat(stateFile); err == nil {
		lines, err := readHexLines(stateFile, 2)
		if err != nil {
			log.Fatal(err)
		}
		seed, message = lines[0], lines[1]
		if len(seed) != 32 {
			log.Fatal(stateFile + ": seed must be 32 bytes")
		}
		finalizeMode = true
	} else {
		seed = make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			log.Fatal(err)
		}
		// Load message from file, CLI argument, or use default
		message = getMessage()
	}

	dr := newSeedReader(seed)
	prepared, err := client.Prepare(dr, message)
	if err != nil {
		log.Fatal(err)
	}

	blinded, state, err := client.Blind(dr, prepared)
	if err != nil {
		log.Fatal(err)
	}

	if !finalizeMode {
		if err := writeHexLines(stateFile, 0600, seed, message); err != nil {
			log.Fatal(err)
		}
		// Write blinded request as wrapped hex (64 chars per line)
		if err := writeWrappedHex(requestFile, 0644, blinded, 64); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Message: %q\n", string(message))
		fmt.Println("Wrote " + requestFile + " and " + stateFile + ".\nSend blinded_request.txt to issuer and wait for\nblinded_sig.txt. Run again with blinded_sig.txt\nto create token.txt")
		return
	}

	reqLines, err := readHexLines(requestFile, 1)
	if err != nil {
		log.Fatal(err)
	}

	if !bytes.Equal(reqLines[0], blinded) {
		log.Fatalf("%s does not match %s - stale request. Delete all intermediate files and start over.",
			requestFile, stateFile)
	}

	respLines, err := readHexLines(responseFile, 1)
	if err != nil {
		fmt.Println("No signature yet.\nWait for blinded_sig.txt and run again.")
		return
	}

	signature, err := client.Finalize(state, respLines[0])
	if err != nil {
		log.Fatalf("finalize failed: %v", err)
	}

	// Create nicely formatted token
	tokenContent := fmt.Sprintf(`# Blind RSA Token
Prepared_message: %s
Signature: %s
`,
		base64.StdEncoding.EncodeToString(prepared),
		wrapBase64(base64.StdEncoding.EncodeToString(signature), 64))

	if err := os.WriteFile(tokenFile, []byte(tokenContent), 0644); err != nil {
		log.Fatal(err)
	}
	fmt.Println(tokenFile + " created.")
}

// getMessage returns the message to be blind-signed.
// Priority: message.txt file > first CLI argument > default message.
// This allows flexible use cases like Monero payment proofs, role credentials,
// bandwidth tokens, or any custom anonymous credential.
func getMessage() []byte {
	// Option 1: Read from message.txt file (useful for long or binary-safe messages)
	if data, err := os.ReadFile(messageFile); err == nil {
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 {
			return trimmed
		}
	}

	// Option 2: Read from first command line argument
	if len(os.Args) > 1 {
		return []byte(os.Args[1])
	}

	// Fallback: default message
	return defaultMessage
}

// wrapBase64 wraps a base64 string into lines of a specified width.
func wrapBase64(s string, width int) string {
	var sb strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		sb.WriteString(s[i:end])
		if end < len(s) {
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// wrapHex wraps a hex string into lines of a specified width.
func wrapHex(s string, width int) string {
	var sb strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		sb.WriteString(s[i:end])
		if end < len(s) {
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// writeWrappedHex writes a byte slice as a wrapped hex string to a file.
func writeWrappedHex(path string, perm os.FileMode, data []byte, width int) error {
	wrapped := wrapHex(hex.EncodeToString(data), width)
	return os.WriteFile(path, []byte(wrapped+"\n"), perm)
}

func newSeedReader(seed []byte) io.Reader {
	block, err := aes.NewCipher(seed)
	if err != nil {
		log.Fatal(err)
	}
	return &seedReader{stream: cipher.NewCTR(block, make([]byte, aes.BlockSize))}
}

type seedReader struct{ stream cipher.Stream }

func (r *seedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	r.stream.XORKeyStream(p, p)
	return len(p), nil
}

func loadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s not found", path)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pk, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA public key", path)
	}
	return pk, nil
}

func writeHexLines(path string, perm os.FileMode, values ...[]byte) error {
	var sb strings.Builder
	for _, v := range values {
		sb.WriteString(hex.EncodeToString(v))
		sb.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(sb.String()), perm)
}

func readHexLines(path string, n int) ([][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// Remove all whitespace to support both single-line and wrapped hex formats
	cleanHex := strings.Join(strings.Fields(string(raw)), "")
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	// If we have more lines than expected values, it's wrapped hex - treat entire file as one value
	if len(lines) > n {
		b, err := hex.DecodeString(cleanHex)
		if err != nil {
			return nil, fmt.Errorf("%s: not valid hex", path)
		}
		return [][]byte{b}, nil
	}

	// Otherwise, use the old logic (one value per line)
	if len(lines) < n {
		return nil, fmt.Errorf("%s: expected %d hex line(s), got %d", path, n, len(lines))
	}

	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		b, err := hex.DecodeString(strings.TrimSpace(lines[i]))
		if err != nil {
			return nil, fmt.Errorf("%s: line %d is not valid hex", path, i+1)
		}
		out[i] = b
	}
	return out, nil
}
