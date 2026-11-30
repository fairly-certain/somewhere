package machined

import (
	"fmt"
)

func firewallTableName(id string) string { return fmt.Sprintf("forge_%s", id[:20]) }
