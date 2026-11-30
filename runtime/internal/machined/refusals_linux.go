package machined

// stepRefusalError keeps a path's compatible code and message and adds the
// failed step and the cause.
func stepRefusalError(code, message string, err error, generic ...error) apiError {
	step, detail := failedStep(err, generic...)
	return apiError{Code: code, Message: message, Step: step, Detail: detail}
}
