package utils

import (
	"errors"
	"os"

	"github.com/mdp/qrterminal/v3"
)

func PrintQR(str string) error {
	// Share URIs use byte mode. The underlying renderer ignores encoding
	// errors; a full ML-DSA root cannot fit in a version 40-L symbol.
	if len(str) > 2953 {
		return errors.New("share URI is too large for a single QR code; use the text URI instead")
	}
	qrterminal.GenerateWithConfig(str, qrterminal.Config{
		Level:     qrterminal.L,
		Writer:    os.Stdout,
		BlackChar: qrterminal.BLACK,
		WhiteChar: qrterminal.WHITE,
	})
	return nil
}
