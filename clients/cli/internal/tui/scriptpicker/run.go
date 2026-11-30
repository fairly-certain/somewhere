package scriptpicker

import (
	"context"
	"errors"
	"io"

	tea "charm.land/bubbletea/v2"
)

var ErrCancelled = errors.New("package script selection cancelled")

type RunOptions struct {
	Options
	Input  io.Reader
	Output io.Writer
}

func Run(ctx context.Context, options RunOptions) (Result, error) {
	program := tea.NewProgram(New(options.Options), tea.WithContext(ctx), tea.WithInput(options.Input), tea.WithOutput(options.Output))
	final, err := program.Run()
	if err != nil {
		return Result{}, err
	}
	model, ok := final.(Model)
	if !ok {
		return Result{}, errors.New("package script picker returned an unexpected model")
	}
	result := model.Result()
	if result.Cancelled {
		return result, ErrCancelled
	}
	return result, nil
}
