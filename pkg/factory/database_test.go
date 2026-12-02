package factory

import (
	"bytes"
	"testing"

	"github.com/free5gc/scp/internal/logger"
	"github.com/stretchr/testify/require"
)

func TestPrintOmitsDatabaseConnectionStrings(t *testing.T) {
	var output bytes.Buffer
	previousOutput := logger.Log.Out
	logger.Log.SetOutput(&output)
	t.Cleanup(func() { logger.Log.SetOutput(previousOutput) })

	const mongoURL = "mongodb://example:synthetic-pass@db.example/test?appName=private-mongo-option"
	db := &DbConfig{
		Type:    "mongodb",
		Mongodb: &MongoDB{Name: "test", Url: mongoURL},
	}
	cfg := &Config{Configuration: &Configuration{Db: db}}
	cfg.Print()

	require.Contains(t, output.String(), "mongodb")
	require.NotContains(t, output.String(), "synthetic-pass")
	require.NotContains(t, output.String(), "private-mongo-option")
	require.Equal(t, mongoURL, cfg.Configuration.Db.Mongodb.Url)
}
