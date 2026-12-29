package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

type Config struct {
	Input    *Input    `yaml:"input"`
	Pipeline *Pipeline `yaml:"pipeline"`
	Output   []Output  `yaml:"output"`
	License  *License  `yaml:"license"`
}

type Input struct {
	Type   string `yaml:"type"`
	Listen string `yaml:"listen"`
}

type Pipeline struct {
	Window  Duration `yaml:"window"`
	Workers int      `yaml:"workers"`
}

type Output struct {
	Type   string `yaml:"type"`
	Target string `yaml:"target"`
}

type License struct {
	Token string `yaml:"token"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	if c.Input == nil {
		return errors.New("config: missing section input")
	}
	switch c.Input.Type {
	case "netflow":
		if c.Input.Listen == "" {
			return errors.New("config: input.listen is required for netflow")
		}
		if _, _, err := net.SplitHostPort(c.Input.Listen); err != nil {
			return fmt.Errorf("config: invalid input.listen: %w", err)
		}
	case "dummy":
	default:
		return fmt.Errorf("config: unsupported input.type %q", c.Input.Type)
	}

	if c.Pipeline == nil {
		return errors.New("config: missing section pipeline")
	}
	if time.Duration(c.Pipeline.Window) <= 0 {
		return errors.New("config: pipeline.window must be positive")
	}
	if c.Pipeline.Workers <= 0 {
		return errors.New("config: pipeline.workers must be positive")
	}

	if len(c.Output) == 0 {
		return errors.New("config: missing section output")
	}
	for i, out := range c.Output {
		switch out.Type {
		case "syslog", "webhook":
			if strings.TrimSpace(out.Target) == "" {
				return fmt.Errorf("config: output[%d].target is required for %s", i, out.Type)
			}
		case "json":
		default:
			return fmt.Errorf("config: unsupported output[%d].type %q", i, out.Type)
		}
	}

	if c.License == nil {
		return errors.New("config: missing section license")
	}
	if strings.TrimSpace(c.License.Token) == "" {
		return errors.New("config: license.token is required")
	}
	return nil
}
