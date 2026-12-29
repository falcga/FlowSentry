// Command flowsentry точка входа FlowSentry
package main

import (
	"context"
	"crypto/rsa"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"flowsentry/internal/aggregate"
	"flowsentry/internal/analysis"
	"flowsentry/internal/config"
	"flowsentry/internal/input/dummy"
	"flowsentry/internal/license"
	"flowsentry/internal/pipeline"
)

// при релизной сборке подставляется линкером
// go build -ldflags "-X main.version=vX.Y.Z".
var version = "5.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("flowsentry", flag.ContinueOnError)
	fs.SetOutput(stdout)
	showVersion := fs.Bool("version", false, "показать версию и выйти")
	configPath := fs.String("config", "", "путь к config.yaml")
	datasetPath := fs.String("dataset", "", "путь к CSV датасета для расчёта метрик")
	featuresPath := fs.String("features", "", "путь к выходному CSV с метриками (по умолчанию stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "flowsentry %s\n", version)
		return 0
	}
	if *datasetPath != "" {
		if err := runAnalysis(*datasetPath, *featuresPath, stdout); err != nil {
			fmt.Fprintf(stdout, "flowsentry %s: %v\n", version, err)
			return 1
		}
		return 0
	}
	if *configPath != "" {
		cfg, err := config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(stdout, "flowsentry %s: %v\n", version, err)
			return 1
		}
		fmt.Fprintf(stdout, "flowsentry %s: config loaded (input=%s, window=%s, outputs=%d)\n",
			version, cfg.Input.Type, time.Duration(cfg.Pipeline.Window), len(cfg.Output))
		if err := checkLicense(cfg, stdout, time.Now()); err != nil {
			fmt.Fprintf(stdout, "flowsentry %s: %v\n", version, err)
			return 1
		}
		if err := runPipeline(cfg, stdout); err != nil {
			fmt.Fprintf(stdout, "flowsentry %s: %v\n", version, err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "flowsentry %s: каркас запущен, конвейер ещё не сконфигурирован\n", version)
	return 0
}

// извлекает метрики из датасета через private-math
func runAnalysis(datasetPath, featuresPath string, stdout io.Writer) error {
	in, err := os.Open(datasetPath)
	if err != nil {
		return fmt.Errorf("open dataset: %w", err)
	}
	defer in.Close()
	records, err := analysis.ReadDatasetCSV(in)
	if err != nil {
		return fmt.Errorf("read dataset: %w", err)
	}
	rows := analysis.Extract(records)
	if featuresPath == "" {
		return analysis.WriteFeaturesCSV(stdout, rows)
	}
	out, err := os.Create(featuresPath)
	if err != nil {
		return fmt.Errorf("create features: %w", err)
	}
	if err := analysis.WriteFeaturesCSV(out, rows); err != nil {
		out.Close()
		return fmt.Errorf("write features: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("close features: %w", err)
	}
	fmt.Fprintf(stdout, "analysis done: %d rows -> %s\n", len(rows), featuresPath)
	return nil
}

// проверяет лицензионный токен и логирует статус
func checkLicense(cfg *config.Config, stdout io.Writer, now time.Time) error {
	pub, err := licenseKey()
	if err != nil {
		return err
	}
	st, err := license.Validate(cfg.License.Token, pub, now)
	if err != nil {
		return err
	}
	if st.Expired {
		fmt.Fprintln(stdout, license.SupportExpiredWarning)
	}
	fmt.Fprintf(stdout, "license valid (perpetual=%v, support_until=%s)\n",
		st.Perpetual, st.SupportUntil.Format(time.DateOnly))
	return nil
}

// загружает публичный ключ из FLOWSENTRY_LICENSE_PUBKEY или встроенный
func licenseKey() (*rsa.PublicKey, error) {
	if path := os.Getenv("FLOWSENTRY_LICENSE_PUBKEY"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read license public key: %w", err)
		}
		return license.ParsePublicKeyPEM(data)
	}
	return license.EmbeddedPublicKey()
}

// собирает и запускает конвейер для выбранного в конфиге источника
func runPipeline(cfg *config.Config, stdout io.Writer) error {
	var reader pipeline.FlowReader
	switch cfg.Input.Type {
	case "dummy":
		reader = dummy.New(sampleFlows())
	default:
		return fmt.Errorf("input.type %q is not implemented yet", cfg.Input.Type)
	}
	buf := aggregate.New(time.Duration(cfg.Pipeline.Window), 1024)
	raw, aggregated := 0, 0
	pipe := &pipeline.Pipeline{
		Reader: reader,
		Sink: func(_ context.Context, in <-chan pipeline.Flow) error {
			for f := range in {
				raw++
				now := f.End
				if now.IsZero() {
					now = time.Now()
				}
				aggregated += len(buf.Add(f, now))
			}
			return nil
		},
	}
	if err := pipe.Run(context.Background()); err != nil {
		return err
	}
	aggregated += len(buf.Drain())
	fmt.Fprintf(stdout, "pipeline done: %d flows processed, %d aggregated\n", raw, aggregated)
	return nil
}

// возвращает демонстрационные потоки для dummy источника
func sampleFlows() []pipeline.Flow {
	now := time.Unix(1700000000, 0)
	src := netip.MustParseAddr("10.0.0.10")
	dst := netip.MustParseAddr("203.0.113.20")
	return []pipeline.Flow{
		{SrcIP: src, DstIP: dst, SrcPort: 50000, DstPort: 4444, Proto: 6, BytesSent: 120, BytesReceived: 40, Start: now, End: now.Add(time.Minute)},
		{SrcIP: src, DstIP: dst, SrcPort: 50001, DstPort: 443, Proto: 6, BytesSent: 800, BytesReceived: 2400, Start: now, End: now.Add(2 * time.Minute)},
	}
}
