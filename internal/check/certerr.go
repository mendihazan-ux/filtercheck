package check

import (
	"crypto/x509"
	"errors"
)

type x509UnknownAuthority = x509.UnknownAuthorityError

// isCertError reports certificate problems that belong to the site itself
// (expired, wrong name) as opposed to an untrusted issuer.
func isCertError(err error) bool {
	var h x509.HostnameError
	var inv x509.CertificateInvalidError
	return errors.As(err, &h) || errors.As(err, &inv)
}
