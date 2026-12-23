package appservice

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/kardianos/service"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
	"github.com/erayselim/offveil/offveil-core/internal/cleanup"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/repair"
	"github.com/erayselim/offveil/offveil-core/internal/resume"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const (
	// Name is the service / LaunchDaemon label (Windows SCM and Darwin plist).
	Name = "offveil-core"
	// DisplayName is shown in services.msc / launchd.
	DisplayName = "offveil core"
	// Description explains the service purpose.
	Description = "offveil network protection daemon (TUN/DNS/desync/tunnel orchestration)"

	resumeRetryDelay = 5 * time.Second
)

// Program implements service.Interface.
type Program struct {
	eng    *engine.Engine
	reg    *cleanup.Registry
	server *ipc.Server
	api    *API

	cancel      context.CancelFunc
	wg          sync.WaitGroup
	stopOnce    sync.Once
	serveIPC    func(context.Context) error
	ipcReady    <-chan struct{}
	exitProcess func(int)
	bootCleanup func()

	// stopSCM asks the service manager to stop this process (no UAC / no sudo:
	// LocalSystem SCM stop, or root launchd unload).
	stopSCM func()
}

func NewProgram() *Program {
	reg := cleanup.NewRegistry()
	eng := engine.New(reg)
	api := &API{Eng: eng}
	p := &Program{
		eng:    eng,
		reg:    reg,
		api:    api,
		server: ipc.NewServer(api),
	}
	api.Shutdown = p.requestShutdown
	p.serveIPC, p.ipcReady, p.exitProcess = p.server.ListenAndServe, p.server.Ready(), os.Exit
	return p
}

func (p *Program) requestShutdown() {
	stop := p.stopSCM
	if stop == nil {
		// Interactive `run`: cancel IPC loop so pipe is released.
		if p.cancel != nil {
			p.cancel()
		}
		return
	}
	go func() {
		// Let the RPC response flush before SCM tears us down.
		time.Sleep(150 * time.Millisecond)
		stop()
	}()
}

func (p *Program) Start(s service.Service) error {
	// Harden data dir and recover any leftover DNS/NRPT/route state from a
	// prior crash or power loss before booting into StateStopped.
	if p.bootCleanup != nil {
		p.bootCleanup()
	} else if s != nil {
		if err := appdir.EnsureRoot(); err != nil {
			slog.Warn("offveil-core: could not harden data dir", "err", err)
		}
		if err := tunnel.CleanDataDir(); err != nil {
			slog.Warn("offveil-core: tunnel data not cleaned", "err", err)
		}
		res := repair.LeftoverNetwork()
		for _, step := range res.Steps {
			if !step.OK {
				slog.Warn("offveil-core: boot leftover cleanup step failed", "step", step.Name, "detail", step.Detail)
			}
		}
		p.eng.WithResumeStore(resume.System())
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.stopSCM = func() {
		if err := stopServiceManager(s); err != nil {
			slog.Warn("offveil-core: service stop failed", "err", err)
			// Fallback: tear down in-process and exit so the daemon never
			// lingers as a zombie without an IPC listener.
			_ = p.Stop(s)
			p.exitProcess(0)
		}
	}

	p.wg.Add(1)
	exited, accepted := make(chan error, 1), make(chan struct{})
	go func() {
		defer p.wg.Done()
		err := p.serveIPC(ctx)
		exited <- err
		select {
		case <-accepted:
			if ctx.Err() == nil {
				slog.Error("ipc server exited unexpectedly", "err", err)
				// Teardown must run outside the listener goroutine: Stop joins it.
				go func() {
					_ = diag.RecordFailure(diag.Failure{Component: "core", Event: "ipc_unavailable", Reason: "listener_exit"})
					p.teardown(p.eng.CrashCleanup)
					p.exitProcess(1) // SCM can now apply its configured failure recovery.
				}()
			}
		case <-ctx.Done():
		}
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-p.ipcReady:
		close(accepted)
	case err := <-exited:
		cancel()
		p.wg.Wait()
		_ = diag.RecordFailure(diag.Failure{Component: "core", Event: "ipc_unavailable", Reason: "listen_failed"})
		return fmt.Errorf("IPC listener did not start: %v", err)
	case <-timer.C:
		cancel()
		_ = p.server.Close()
		p.wg.Wait()
		return fmt.Errorf("IPC listener readiness timed out")
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.resumeProtection(ctx)
	}()
	slog.Info("offveil-core started", "service", Name)
	return nil
}

// resumeProtection restores protection after a crash. The engine decides
// whether it is wanted and how many tries are left.
func (p *Program) resumeProtection(ctx context.Context) {
	for p.eng.Resume(ctx) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(resumeRetryDelay):
		}
	}
}

func (p *Program) Stop(s service.Service) error {
	_ = s
	p.teardown(func(reason string) {
		_, _ = p.eng.Stop()
		p.eng.CrashCleanup(reason)
	})
	return nil
}

// teardown releases everything the process owns. stopEngine must leave no DNS
// or route behind (docs/contracts.md, Lifecycle and cleanup).
func (p *Program) teardown(stopEngine func(reason string)) {
	p.stopOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		slog.Info("offveil-core stopping")
		stopEngine("service_stop")
		_ = p.server.Close()
		p.wg.Wait()
		slog.Info("offveil-core stopped")
	})
}

// NewService builds a service.Service for this program.
func NewService(p *Program) (service.Service, error) {
	svc, err := service.New(p, Config())
	if err != nil {
		return nil, fmt.Errorf("service.New: %w", err)
	}
	return svc, nil
}

// Engine exposes the engine for interactive/debug use.
func (p *Program) Engine() *engine.Engine { return p.eng }
