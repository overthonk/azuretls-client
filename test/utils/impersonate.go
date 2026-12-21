package utils

import (
	"fmt"
	"strings"
)

type ImpersonateResponse struct {
	Http3 struct {
		HeaderOrder []string `json:"header_order"`
	} `json:"http3"`
}

// ValidateHTTP3HeaderOrder validates header order for HTTP/3 responses
// expectedOrder contains the expected order of headers (case-insensitive)
// impersonateResponse contains the parsed response from fp.impersonate.pro
func ValidateHTTP3HeaderOrder(expectedOrder []string, impersonateResponse *ImpersonateResponse) error {
	headers := impersonateResponse.Http3.HeaderOrder
	if len(headers) == 0 {
		return fmt.Errorf("no HTTP/3 headers found in response")
	}

	var startIndex int

	for _, header := range headers {
		if strings.HasPrefix(header, ":") {
			startIndex++
		}
	}

	for i, header := range expectedOrder {
		if i+startIndex >= len(headers) {
			return fmt.Errorf("expected header '%s' not found in HTTP/3 response", header)
		}

		actualHeader := strings.ToLower(headers[i+startIndex])
		expectedHeader := strings.ToLower(header)

		if actualHeader != expectedHeader {
			return fmt.Errorf("header order mismatch: expected '%s', got '%s'", expectedHeader, actualHeader)
		}
	}

	return nil
}
