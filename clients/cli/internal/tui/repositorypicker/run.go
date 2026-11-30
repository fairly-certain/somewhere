package repositorypicker

import (
	"context"
	"errors"
	"io"
	"os"

	tea "charm.land/bubbletea/v2"
)

var ErrCancelled = errors.New("repository selection cancelled")

type RunOptions struct {
	Options
	Input  io.Reader
	Output io.Writer
}

func Run(ctx context.Context, options RunOptions) (Result, error) {
	options.Context = ctx
	program := tea.NewProgram(New(options.Options), tea.WithContext(ctx), tea.WithInput(options.Input), tea.WithOutput(options.Output))
	final, err := program.Run()
	if err != nil {
		return Result{}, err
	}
	model, ok := final.(Model)
	if !ok {
		return Result{}, errors.New("repository picker returned an unexpected model")
	}
	result := model.Result()
	if result.Cancelled {
		return result, ErrCancelled
	}
	return result, nil
}

func IsTerminal(input io.Reader, output io.Writer) bool {
	in, inOK := input.(*os.File)
	out, outOK := output.(*os.File)
	if !inOK || !outOK {
		return false
	}
	inInfo, inErr := in.Stat()
	outInfo, outErr := out.Stat()
	return inErr == nil && outErr == nil && inInfo.Mode()&os.ModeCharDevice != 0 && outInfo.Mode()&os.ModeCharDevice != 0
}
