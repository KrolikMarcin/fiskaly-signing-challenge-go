package service

// WithDefaults exposes Config.withDefaults to the external tests.
func WithDefaults(c Config) Config { return c.withDefaults() }
