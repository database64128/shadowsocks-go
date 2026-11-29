package service

import (
	"crypto/tls"
	"fmt"

	"github.com/database64128/shadowsocks-go/tlscerts"
)

// TLSConfig is the TLS configuration for the service.
type TLSConfig struct {
	tlscerts.Config

	// Servers is the list of TLS server configurations.
	Servers []TLSServerConfig `json:"servers,omitzero"`
}

// TLSServerConfig is the TLS server-side configuration.
type TLSServerConfig struct {
	// Name is the name of the TLS server configuration.
	Name string `json:"name"`

	// CertList is the name of the certificate list in the certificate store,
	// used as the server certificate for TLS.
	CertList string `json:"certList,omitzero"`

	// ClientCAs is the name of the X.509 certificate pool in the certificate store,
	// used as the root CA set for verifying client certificates.
	ClientCAs string `json:"clientCAs,omitzero"`

	// EncryptedClientHelloKeys are the ECH keys to use when a client attempts ECH.
	EncryptedClientHelloKeys []EncryptedClientHelloKey `json:"encryptedClientHelloKeys,omitzero"`

	// RequireAndVerifyClientCert controls whether to require and verify client certificates.
	RequireAndVerifyClientCert bool `json:"requireAndVerifyClientCert,omitzero"`
}

// NewTLSConfig creates a new [*tls.Config] for cfg.
func (cfg *TLSServerConfig) NewTLSConfig(tlsCertStore *tlscerts.Store) (*tls.Config, error) {
	tlsConfig := &tls.Config{}

	if cfg.CertList != "" {
		certList, ok := tlsCertStore.GetCertList(cfg.CertList)
		if !ok {
			return nil, fmt.Errorf("certificate list %q not found", cfg.CertList)
		}
		tlsConfig.Certificates, tlsConfig.GetCertificate = certList.GetCertificateFunc()
	}

	if cfg.ClientCAs != "" {
		pool, ok := tlsCertStore.GetX509CertPool(cfg.ClientCAs)
		if !ok {
			return nil, fmt.Errorf("client CA X.509 certificate pool %q not found", cfg.ClientCAs)
		}
		tlsConfig.ClientCAs = pool
	}

	if echKeys := cfg.EncryptedClientHelloKeys; len(echKeys) > 0 {
		tlsECHKeys := make([]tls.EncryptedClientHelloKey, len(echKeys))
		for j, key := range echKeys {
			tlsECHKeys[j] = tls.EncryptedClientHelloKey{
				Config:      key.Config,
				PrivateKey:  key.PrivateKey,
				SendAsRetry: key.SendAsRetry,
			}
		}
		tlsConfig.EncryptedClientHelloKeys = tlsECHKeys
	}

	if cfg.RequireAndVerifyClientCert {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsConfig, nil
}
