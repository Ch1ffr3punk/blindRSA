package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

const (
	pubKeyFile = "issuer_public.pem"
	tokenFile  = "token.txt"
)

func main() {
	pk, err := loadPublicKey(pubKeyFile)
	if err != nil {
		log.Fatal(err)
	}

	verifier, err := blindrsa.NewClient(blindrsa.SHA384PSSRandomized, pk)
	if err != nil {
		log.Fatal(err)
	}

	// Parse the formatted token file, supporting multi-line signatures
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		log.Fatal(tokenFile + " not found.")
	}

	var preparedB64, sigB64 string
	inSignature := false

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Prepared_message:") {
			preparedB64 = strings.TrimSpace(strings.TrimPrefix(line, "Prepared_message:"))
			inSignature = false
		} else if strings.HasPrefix(line, "Signature:") {
			sigB64 = strings.TrimSpace(strings.TrimPrefix(line, "Signature:"))
			inSignature = true
		} else if inSignature {
			// Accumulate continuation lines for the multi-line signature
			sigB64 += line
		}
	}

	if preparedB64 == "" || sigB64 == "" {
		log.Fatal(tokenFile + ": missing Prepared_message or Signature field")
	}

	prepared, err := base64.StdEncoding.DecodeString(preparedB64)
	if err != nil {
		log.Fatal(tokenFile + ": Prepared_message is not valid base64")
	}

	signature, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		log.Fatal(tokenFile + ": Signature is not valid base64")
	}

	if err := verifier.Verify(prepared, signature); err != nil {
		fmt.Printf("Not authorized: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Authorized: The token is valid.")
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
