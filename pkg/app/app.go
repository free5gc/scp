package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/free5gc/openapi"
	scp_context "github.com/free5gc/scp/internal/context"
	"github.com/free5gc/scp/internal/db"
	"github.com/free5gc/scp/internal/db/dbfactory"
	"github.com/free5gc/scp/internal/logger"
	"github.com/free5gc/scp/internal/sbi"
	"github.com/free5gc/scp/internal/sbi/consumer"
	"github.com/free5gc/scp/internal/sbi/processor"
	"github.com/free5gc/scp/pkg/factory"
	"github.com/sirupsen/logrus"
)

type ScpApp struct {
	store  db.ScpDbOperation
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	cfg    *factory.Config

	scpCtx    *scp_context.ScpContext
	consumer  *consumer.Consumer
	proc      *processor.Processor
	sbiServer *sbi.Server
}

func NewApp(cfg *factory.Config, tlsKeyLogPath string) (*ScpApp, error) {
	if err := openapi.ConfigureHTTP2Clients(
		cfg.GetReadIdleTimeout(), cfg.GetPingTimeout(), cfg.GetTLSVerify(),
	); err != nil {
		return nil, err
	}
	var err error
	scp := &ScpApp{cfg: cfg}
	scp.SetLogEnable(cfg.GetLogEnable())
	scp.SetLogLevel(cfg.GetLogLevel())
	scp.SetReportCaller(cfg.GetLogReportCaller())

	if scp.scpCtx, err = scp_context.NewContext(scp); err != nil {
		return nil, err
	}
	if scp.consumer, err = consumer.NewConsumer(scp); err != nil {
		return nil, err
	}
	dbConfig, err := cfg.Configuration.DatabaseConfig()
	if err != nil {
		return nil, err
	}
	dbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if scp.store, err = dbfactory.Open(dbCtx, dbConfig); err != nil {
		return nil, fmt.Errorf("initialize SCP database: %w", err)
	}
	if scp.proc, err = processor.NewProcessor(scp, scp.store); err != nil {
		scp.closeDatabase()
		return nil, err
	}
	if scp.sbiServer, err = sbi.NewServer(scp, tlsKeyLogPath); err != nil {
		scp.closeDatabase()
		return nil, err
	}
	return scp, nil
}

func (a *ScpApp) Config() *factory.Config {
	return a.cfg
}

func (a *ScpApp) Context() *scp_context.ScpContext {
	return a.scpCtx
}

func (a *ScpApp) Consumer() *consumer.Consumer {
	return a.consumer
}

func (a *ScpApp) Processor() *processor.Processor {
	return a.proc
}

func (a *ScpApp) SbiServer() *sbi.Server {
	return a.sbiServer
}

func (a *ScpApp) SetLogEnable(enable bool) {
	logger.MainLog.Infof("Log enable is set to [%v]", enable)
	if enable && logger.Log.Out == os.Stderr {
		return
	} else if !enable && logger.Log.Out == io.Discard {
		return
	}

	a.cfg.SetLogEnable(enable)
	if enable {
		logger.Log.SetOutput(os.Stderr)
	} else {
		logger.Log.SetOutput(io.Discard)
	}
}

func (a *ScpApp) SetLogLevel(level string) {
	lvl, err := logrus.ParseLevel(level)
	if err != nil {
		logger.MainLog.Warnf("Log level [%s] is invalid", level)
		return
	}

	logger.MainLog.Infof("Log level is set to [%s]", level)
	if lvl == logger.Log.GetLevel() {
		return
	}

	a.cfg.SetLogLevel(level)
	logger.Log.SetLevel(lvl)
}

func (a *ScpApp) SetReportCaller(reportCaller bool) {
	logger.MainLog.Infof("Report Caller is set to [%v]", reportCaller)
	if reportCaller == logger.Log.ReportCaller {
		return
	}

	a.cfg.SetLogReportCaller(reportCaller)
	logger.Log.SetReportCaller(reportCaller)
}

func (a *ScpApp) closeDatabase() {
	if a.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.store.Close(ctx); err != nil {
		logger.MainLog.Errorf("close SCP database: %v", err)
	}
}

func (a *ScpApp) Run(parent context.Context) error {
	defer a.closeDatabase()
	if parent == nil {
		parent = context.Background()
	}
	a.ctx, a.cancel = context.WithCancel(parent)
	defer a.cancel()
	if err := a.sbiServer.Run(&a.wg); err != nil {
		return err
	}
	if err := a.consumer.RegisterNFInstance(a.ctx); err != nil {
		a.sbiServer.Stop()
		a.wg.Wait()
		return err
	}
	// Only a registered profile has something to keep alive. a.wg then also waits for the heartbeat goroutine.
	a.consumer.StartHeartbeat(a.ctx, &a.wg)
	<-a.ctx.Done()
	logger.MainLog.Infof("Shutdown SCP ...")
	a.sbiServer.Stop()
	a.wg.Wait()
	terminateCtx, terminateCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer terminateCancel()
	a.Terminate(terminateCtx)
	logger.MainLog.Infof("SCP exited")
	return nil
}

func (a *ScpApp) WaitRoutineStopped() {
	a.wg.Wait()
}

func (a *ScpApp) Start(ctx context.Context) {
	if err := a.Run(ctx); err != nil {
		logger.MainLog.Errorf("SCP Run err: %v", err)
	}
}

func (a *ScpApp) Terminate(ctx context.Context) {
	logger.MainLog.Infof("Terminating SCP...")

	// no heartbeat PATCH or re-registration PUT may land after the deregistration
	a.consumer.WaitHeartbeatStopped()

	// deregister with NRF
	if err := a.consumer.DeregisterNFInstance(ctx); err != nil {
		logger.MainLog.Error(err)
	} else {
		logger.MainLog.Infof("Deregister from NRF successfully")
	}
	logger.MainLog.Infof("SCP terminated")
}
