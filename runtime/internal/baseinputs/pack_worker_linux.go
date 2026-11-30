//go:build linux

package baseinputs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

type packDataRequest struct {
	PlanSHA256    string           `json:"plan_sha256"`
	Host          string           `json:"host"`
	Port          int              `json:"port"`
	Name          string           `json:"name"`
	User          string           `json:"user"`
	LocalHost     string           `json:"local_host"`
	LocalPort     int              `json:"local_port"`
	LocalName     string           `json:"local_name"`
	LocalUser     string           `json:"local_user"`
	LocalPassword string           `json:"local_password"`
	Schema        string           `json:"schema"`
	StackDir      string           `json:"stack_dir"`
	Fetch         *DataFetchResult `json:"fetch,omitempty"`
}

type packDataReply struct {
	Exists           *bool            `json:"exists,omitempty"`
	Marker           *bool            `json:"marker,omitempty"`
	SourceVersion    string           `json:"source_version,omitempty"`
	LocalVersion     string           `json:"local_version,omitempty"`
	SchemaSHA256     string           `json:"schema_sha256,omitempty"`
	SchemaNamespaces []string         `json:"schema_namespaces,omitempty"`
	Fetch            *DataFetchResult `json:"fetch,omitempty"`
}

func newPackDataRequest(cfg config.Config, prepared PreparedData, stack string) packDataRequest {
	db := cfg.Database
	return packDataRequest{
		PlanSHA256: prepared.SHA256, Host: prepared.Plan.DatabaseHost, Port: prepared.Plan.DatabasePort,
		Name: db.Name, User: db.User, LocalHost: db.LocalHost, LocalPort: db.LocalPort, LocalName: db.LocalName,
		LocalUser: db.LocalUser, LocalPassword: db.LocalPassword, Schema: db.Schema, StackDir: stack,
	}
}

type packDataWorker struct {
	program *os.File
	home    string
	user    string
	lease   *os.File
}

type packDataOutput struct{ buf bytes.Buffer }

func (o *packDataOutput) Write(input []byte) (int, error) {
	if o.buf.Len()+len(input) > basework.MaxReceiptBytes {
		return 0, errors.New("base pack database reply exceeds its size limit")
	}
	return o.buf.Write(input)
}

// verifiedPackWorker copies the approved helper to sealed memory. An open
// descriptor alone would still allow the workspace owner to mutate its bytes.
func verifiedPackWorker(ctx context.Context, metadata *os.Root, expected string) (*os.File, error) {
	file, err := strictfile.Open(metadata, "provision/guest/workload-guest", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 1000 || stat.Nlink != 1 || info.Mode() != 0o755 || info.Size() < 1 || info.Size() > 16<<20 {
		return nil, errors.New("base pack guest helper is not an owned executable of approved size")
	}
	fd, err := unix.MemfdCreate("somewhere-base-pack", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	program := os.NewFile(uintptr(fd), "base-pack-guest")
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(program, hash), io.LimitReader(contextReader{ctx: ctx, reader: file}, (16<<20)+1))
	if err != nil || written != info.Size() || hex.EncodeToString(hash.Sum(nil)) != expected {
		_ = program.Close()
		return nil, errors.New("base pack guest helper differs from its approval")
	}
	if err := program.Chmod(0o555); err == nil {
		_, err = unix.FcntlInt(program.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
		if err == nil {
			return program, nil
		}
	}
	_ = program.Close()
	return nil, errors.New("cannot protect approved base pack executable")
}

func (w packDataWorker) call(ctx context.Context, action string, request packDataRequest, credential []byte, workLease *os.File) (packDataReply, error) {
	var reply packDataReply
	var header bytes.Buffer
	if err := json.NewEncoder(&header).Encode(request); err != nil {
		return reply, err
	}
	files := []*os.File{w.lease}
	if workLease != nil {
		files = append(files, workLease)
	}
	executable := "/proc/self/fd/" + strconv.Itoa(3+len(files))
	command := exec.CommandContext(ctx, executable, "base-data", action) //nolint:forbidigo // debt(process): executes the sealed pack helper with the inherited workspace lease
	files = append(files, w.program)
	command.ExtraFiles = files
	command.Dir = w.home
	command.Env = []string{"HOME=" + w.home, "USER=" + w.user, "LOGNAME=" + w.user, "LANG=C.UTF-8", "PATH=/usr/bin:/bin", "PGPASSFILE=/dev/null", "PGSERVICEFILE=/dev/null", "PGCONNECT_TIMEOUT=15"}
	command.Stdin = io.MultiReader(&header, bytes.NewReader(credential))
	command.WaitDelay = runner.WaitDelay
	if os.Geteuid() == 0 {
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	}
	var output packDataOutput
	command.Stdout = &output
	// Worker diagnostics can include upstream connection strings. Only its
	// structured receipt may be relayed outside the guest.
	if err := command.Run(); err != nil {
		return reply, fmt.Errorf("base pack database %s failed: %w", action, err)
	}
	if decode(output.buf.Bytes(), &reply) != nil {
		return packDataReply{}, errors.New("base pack returned an invalid database reply")
	}
	return reply, nil
}

func verifyPackData(ctx context.Context, plan SealingPlan, cfg config.Config, home, guestUser string, metadata *os.Root, lease *os.File) (string, error) {
	program, err := verifiedPackWorker(ctx, metadata, plan.Data.Plan.Build.Plan.Spec.Pack.GuestSHA256)
	if err != nil {
		return "", err
	}
	defer func() { _ = program.Close() }()
	request := newPackDataRequest(cfg, plan.Data, filepath.Join(home, "stack"))
	request.Fetch = &plan.Result.Fetch
	worker := packDataWorker{program: program, home: home, user: guestUser, lease: lease}
	reply, err := worker.call(ctx, "verify", request, nil, nil)
	return reply.LocalVersion, err
}
