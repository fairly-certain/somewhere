package kernel

// LayerName names a policy layer.
type LayerName string

// The layers referenced by kernel capability schemas.
const (
	LayerUser      LayerName = "user"
	LayerWorkspace LayerName = "workspace"
)

// Reply is how a person may answer an ask.
type Reply string

// The replies referenced by kernel capability schemas.
const (
	ReplyOnce   Reply = "once"
	ReplyAlways Reply = "always"
	ReplyReject Reply = "reject"
)
