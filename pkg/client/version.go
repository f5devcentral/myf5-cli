package client

const (
	// Version is the semantic version of the myf5 CLI used for User-Agent headers.
	Version = "1.2.0"

	// DefaultUserAgent is the standard HTTP User-Agent header sent by myf5 API clients.
	DefaultUserAgent = "myf5-cli-go/" + Version
)
