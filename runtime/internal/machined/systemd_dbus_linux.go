//go:build linux

package machined

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	systemdName      = "org.freedesktop.systemd1"
	systemdManager   = "org.freedesktop.systemd1.Manager"
	systemdUnitIface = "org.freedesktop.systemd1.Unit"
	systemdService   = "org.freedesktop.systemd1.Service"
	systemdPath      = dbus.ObjectPath("/org/freedesktop/systemd1")
)

var errSystemdDBusUnavailable = errors.New("systemd D-Bus observation unavailable")

type systemdJob struct {
	ID   uint32
	Path dbus.ObjectPath
}

type systemdSession struct {
	conn   *dbus.Conn
	owner  string
	cancel context.CancelFunc
}

func openSystemdDBus(ctx context.Context) (*systemdSession, error) {
	// Never follow an environment-selected session, remote bus or user socket.
	// Bound connection establishment (dial, auth, Hello) and owner binding to 3s without
	// tying the live session lifetime to an already-cancelled timeout context.
	connCtx, connCancel := context.WithCancel(ctx)
	timer := time.AfterFunc(3*time.Second, connCancel)
	rawConn, err := (&net.Dialer{}).DialContext(connCtx, "unix", "/run/dbus/system_bus_socket")
	if err != nil {
		timer.Stop()
		connCancel()
		return nil, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	uconn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		timer.Stop()
		connCancel()
		return nil, fmt.Errorf("%w: unexpected connection type %T", errSystemdDBusUnavailable, rawConn)
	}
	conn, err := dbus.ConnectUnix(uconn, dbus.WithContext(connCtx), dbus.WithAuth(dbus.AuthExternal(strconv.Itoa(os.Geteuid()))))
	if err != nil {
		_ = uconn.Close()
		timer.Stop()
		connCancel()
		return nil, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	session, err := bindSystemd(connCtx, conn)
	if !timer.Stop() || err != nil {
		_ = conn.Close()
		connCancel()
		if err == nil {
			err = context.DeadlineExceeded
		}
		return nil, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	session.cancel = connCancel
	return session, nil
}

func bindSystemd(ctx context.Context, conn *dbus.Conn) (*systemdSession, error) {
	callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var owner string
	if err := conn.BusObject().CallWithContext(callCtx, "org.freedesktop.DBus.GetNameOwner", 0, systemdName).Store(&owner); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(owner, ":") {
		return nil, errors.New("systemd has no unique service owner")
	}
	var uid uint32
	if err := conn.BusObject().CallWithContext(callCtx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, owner).Store(&uid); err != nil {
		return nil, err
	}
	if uid != 0 {
		return nil, errors.New("systemd service runs as an unexpected user")
	}
	return &systemdSession{conn: conn, owner: owner}, nil
}

func (s *systemdSession) close() {
	if s != nil {
		if s.conn != nil {
			_ = s.conn.Close()
		}
		if s.cancel != nil {
			s.cancel()
		}
	}
}

func isDBusErrorName(err error, names ...string) bool {
	var dbusErr dbus.Error
	return errors.As(err, &dbusErr) && slices.Contains(names, dbusErr.Name)
}

func systemdProperty[T any](properties map[string]dbus.Variant, name string) (T, error) {
	var result T
	value, ok := properties[name]
	if !ok {
		return result, fmt.Errorf("systemd property %s is unavailable", name)
	}
	err := dbus.Store([]any{value.Value()}, &result)
	return result, err
}

func systemdDBusProperties(unitProps, serviceProps map[string]dbus.Variant) (map[string]string, error) {
	loadState, err := systemdProperty[string](unitProps, "LoadState")
	if err != nil {
		return nil, err
	}
	activeState, err := systemdProperty[string](unitProps, "ActiveState")
	if err != nil {
		return nil, err
	}
	subState, err := systemdProperty[string](unitProps, "SubState")
	if err != nil {
		return nil, err
	}
	invocationBytes, err := systemdProperty[[]byte](unitProps, "InvocationID")
	if err != nil {
		return nil, err
	}
	job, err := systemdProperty[systemdJob](unitProps, "Job")
	if err != nil {
		return nil, err
	}
	mainPID, err := systemdProperty[uint32](serviceProps, "MainPID")
	if err != nil {
		return nil, err
	}
	controlGroup, err := systemdProperty[string](serviceProps, "ControlGroup")
	if err != nil {
		return nil, err
	}
	memoryCurrent, err := systemdProperty[uint64](serviceProps, "MemoryCurrent")
	if err != nil {
		return nil, err
	}
	jobText := ""
	if job.ID != 0 {
		jobText = strconv.FormatUint(uint64(job.ID), 10)
	}
	memoryText := "[not set]"
	if memoryCurrent != math.MaxUint64 {
		memoryText = strconv.FormatUint(memoryCurrent, 10)
	}
	return map[string]string{
		"LoadState":     loadState,
		"ActiveState":   activeState,
		"SubState":      subState,
		"MainPID":       strconv.FormatUint(uint64(mainPID), 10),
		"InvocationID":  hex.EncodeToString(invocationBytes),
		"ControlGroup":  controlGroup,
		"MemoryCurrent": memoryText,
		"Job":           jobText,
	}, nil
}

func (s *systemdSession) observeUnit(ctx context.Context, attempt LaunchAttempt) (unitObservation, error) {
	callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var unitPath dbus.ObjectPath
	err := s.conn.Object(s.owner, systemdPath).CallWithContext(callCtx, systemdManager+".GetUnit", dbus.FlagNoAutoStart, attempt.Plan.UnitName).Store(&unitPath)
	if err != nil {
		if isDBusErrorName(err, "org.freedesktop.systemd1.NoSuchUnit") {
			observation, parseErr := parseSystemdProperties(map[string]string{"LoadState": "not-found", "MainPID": "0", "Job": ""}, nil, attempt)
			if parseErr != nil {
				return unitObservation{}, parseErr
			}
			return observation, nil
		}
		return unitObservation{}, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	unitObj := s.conn.Object(s.owner, unitPath)
	var unitProps map[string]dbus.Variant
	if err := unitObj.CallWithContext(callCtx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, systemdUnitIface).Store(&unitProps); err != nil {
		if isDBusErrorName(err, "org.freedesktop.systemd1.NoSuchUnit", "org.freedesktop.DBus.Error.UnknownObject") {
			return parseSystemdProperties(map[string]string{"LoadState": "not-found", "MainPID": "0", "Job": ""}, nil, attempt)
		}
		return unitObservation{}, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	var serviceProps map[string]dbus.Variant
	if err := unitObj.CallWithContext(callCtx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, systemdService).Store(&serviceProps); err != nil {
		if isDBusErrorName(err, "org.freedesktop.systemd1.NoSuchUnit", "org.freedesktop.DBus.Error.UnknownObject") {
			return parseSystemdProperties(map[string]string{"LoadState": "not-found", "MainPID": "0", "Job": ""}, nil, attempt)
		}
		return unitObservation{}, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	properties, err := systemdDBusProperties(unitProps, serviceProps)
	if err != nil {
		return unitObservation{}, fmt.Errorf("%w: %w", errSystemdDBusUnavailable, err)
	}
	observation, err := parseSystemdProperties(properties, nil, attempt)
	if err != nil {
		return unitObservation{}, err
	}
	if err := checkUnitCgroupEmpty(observation); err != nil {
		return unitObservation{}, err
	}
	return observation, nil
}
