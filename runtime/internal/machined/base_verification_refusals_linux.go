package machined

import "github.com/fairly-certain/somewhere/runtime/internal/baseverify"

// verificationRefusal keeps the verification routes' historical code and
// message and adds the refusing step and its cause.
func verificationRefusal(err error) apiError {
	return stepRefusalError("base-verification-reserved", ErrBaseVerification.Error(), err, ErrBaseVerification, baseverify.ErrInspection)
}

// publicationRefusal keeps the publication routes' historical code and message
// and adds the refusing step and its cause.
func publicationRefusal(err error) apiError {
	return stepRefusalError("application-base-unavailable", "inspect the retained application construction, complete campaign and expected publication", err, ErrBasePublication, ErrBaseVerification)
}
