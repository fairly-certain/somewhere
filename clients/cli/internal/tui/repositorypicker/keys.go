package repositorypicker

import "charm.land/bubbles/v2/key"

type keyMap struct {
	Editor key.Binding
	Action key.Binding
	All    key.Binding
}

func defaultKeys() keyMap {
	return keyMap{
		Editor: key.NewBinding(key.WithKeys("e"), key.WithHelp("e", "editor")),
		Action: key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "action")),
		All:    key.NewBinding(key.WithKeys("."), key.WithHelp(".", "entire stack")),
	}
}
