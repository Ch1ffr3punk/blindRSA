package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

const (
	privKeyFile  = "issuer_private.pem"
	pubKeyFile   = "issuer_public.pem"
	requestFile  = "blinded_request.txt"
	responseFile = "blinded_sig.txt"
	keyBits      = 4096
)

func main() {
	sk, err := loadOrCreateKey()
	if err != nil {
		log.Fatal(err)
	}

	raw, err := os.ReadFile(requestFile)
	if err != nil {
		fmt.Println("Keys ready. Wait for " + requestFile + "")
		return
	}

	// Remove all whitespace to support both single-line and wrapped hex formats
	blinded, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		log.Fatal(requestFile + " is not valid hex")
	}

	sig, err := blindrsa.NewSigner(sk).BlindSign(blinded)
	if err != nil {
		log.Fatal(err)
	}

	// Write signature as wrapped hex (64 chars per line)
	if err := writeWrappedHex(responseFile, 0644, sig, 64); err != nil {
		log.Fatal(err)
	}

	fmt.Println("Signed " + requestFile + " -> " + responseFile)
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

func loadOrCreateKey() (*rsa.PrivateKey, error) {
	if _, err := os.Stat(privKeyFile); os.IsNotExist(err) {
		sk, err := rsa.GenerateKey(rand.Reader, keyBits)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(sk)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(privKeyFile,
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
			return nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(sk.Public())
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(pubKeyFile,
			pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0644); err != nil {
			return nil, err
		}
		fmt.Printf("Created %s (keep secret!) and %s (%d bit).\n", privKeyFile, pubKeyFile, keyBits)
		return sk, nil
	}

	data, err := os.ReadFile(privKeyFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", privKeyFile)
	}

	var sk *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an RSA key", privKeyFile)
		}
		sk = rsaKey
	} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		sk = k
	} else {
		return nil, fmt.Errorf("%s: cannot parse private key", privKeyFile)
	}

	if sk.N.BitLen() != keyBits {
		return nil, fmt.Errorf("key is %d bit, expected %d bit", sk.N.BitLen(), keyBits)
	}
	sk.Precompute()
	if err := sk.Validate(); err != nil {
		return nil, err
	}
	return sk, nil
}
