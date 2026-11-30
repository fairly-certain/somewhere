package kernel

import (
	"fmt"
)

// ViewRegistry is the registry View's name.
const ViewRegistry = "registry"

// Read is a view action as the View read it makes: its View and its arguments, each value
// as text.
func (a Action) Read() ViewRead {
	read := ViewRead{View: a.View}
	for name, value := range a.Arguments {
		if read.Arguments == nil {
			read.Arguments = make(map[string]string, len(a.Arguments))
		}
		if text, ok := value.(string); ok {
			read.Arguments[name] = text
			continue
		}
		read.Arguments[name] = fmt.Sprint(value)
	}
	return read
}
