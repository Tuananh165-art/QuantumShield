package fixture

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
)

func examples(data []byte) {
	// ruleid: go-legacy-tls-minimum
	cfg := tls.Config{MinVersion: tls.VersionTLS10}
	// ruleid: go-legacy-tls-minimum
	cfg.MinVersion = tls.VersionTLS11
	// ok: go-legacy-tls-minimum
	cfg.MinVersion = tls.VersionTLS13
	// ruleid: go-tls-skip-certificate-verification
	_ = tls.Config{InsecureSkipVerify: true}
	// ruleid: go-tls-skip-certificate-verification
	cfg.InsecureSkipVerify = true
	// ok: go-tls-skip-certificate-verification
	cfg.InsecureSkipVerify = false
	_ = cfg
	// ruleid: go-legacy-hash
	_ = md5.Sum(data)
	// ruleid: go-legacy-hash
	_ = sha1.New()
	// ok: go-legacy-hash
	_ = sha256.Sum256(data)
}
