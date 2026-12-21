package wire

import "time"

// DeviceStart is POST /device's body.
type DeviceStart struct {
	Client string `json:"client"`
}

// DeviceCode is POST /device's answer (RFC 8628 section 3.2).
type DeviceCode struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceTokenRequest is POST /device/token's body.
type DeviceTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

// DeviceToken is POST /device/token's answer once the login is approved.
type DeviceToken struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresIn   int       `json:"expires_in"`
	Expires     time.Time `json:"expires"`
}

// DeviceError is POST /device/token's answer while it is not approved:
// {"error":"authorization_pending"} and the other RFC 8628 codes.
type DeviceError struct {
	Error string `json:"error"`
}
