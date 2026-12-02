//go:build linux

package migration

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdFileDescriptorCandidate = 3
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdNameCandidate           = "schema56-host-agent"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentLookupCandidate func(
	string,
) (string, bool)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate func(
	string,
) error

// claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentHostAgentSystemdListenerCandidate
// accepts exactly one named systemd socket-activation descriptor. It never
// binds, replaces or unlinks the manager-owned socket path.
func claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentHostAgentSystemdListenerCandidate() (
	*net.UnixListener,
	error,
) {
	file := os.NewFile(
		uintptr(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdFileDescriptorCandidate),
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdNameCandidate,
	)
	if file == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return claimSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdListenerCandidate(
		file,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate,
		os.Geteuid(),
		os.Getpid(),
		os.LookupEnv,
		os.Unsetenv,
	)
}

// The supplied file is consumed on both success and failure. net.FileListener
// duplicates a valid descriptor before the original is closed.
func claimSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdListenerCandidate(
	file *os.File,
	expectedPath string,
	effectiveUID int,
	processID int,
	lookup schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentLookupCandidate,
	unset schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate,
) (*net.UnixListener, error) {
	if effectiveUID != 0 {
		if file != nil {
			_ = file.Close()
		}
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return claimSchema56PostgresExternalAdminPlaneProtocolControllerSystemdUnixListenerCandidate(
		file,
		expectedPath,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdNameCandidate,
		0,
		0o660,
		processID,
		lookup,
		unset,
	)
}

func claimSchema56PostgresExternalAdminPlaneProtocolControllerSystemdUnixListenerCandidate(
	file *os.File,
	expectedPath string,
	expectedDescriptorName string,
	expectedOwnerUID uint32,
	expectedMode os.FileMode,
	processID int,
	lookup schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentLookupCandidate,
	unset schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate,
) (*net.UnixListener, error) {
	if file == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer file.Close()
	if processID <= 0 || lookup == nil || unset == nil || expectedPath == "" ||
		expectedDescriptorName == "" || expectedMode&os.ModePerm != expectedMode ||
		!filepath.IsAbs(expectedPath) || filepath.Clean(expectedPath) != expectedPath {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	required := map[string]string{
		"LISTEN_PID":     strconv.Itoa(processID),
		"LISTEN_FDS":     "1",
		"LISTEN_FDNAMES": expectedDescriptorName,
	}
	for name, expected := range required {
		actual, present := lookup(name)
		if !present || actual != expected {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	fileDescriptor := int(file.Fd())
	socketType, err := unix.GetsockoptInt(fileDescriptor, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || socketType != unix.SOCK_STREAM {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	accepting, err := unix.GetsockoptInt(fileDescriptor, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil || accepting != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	closeListener := true
	defer func() {
		if closeListener {
			_ = unixListener.Close()
		}
	}()
	if unixListener.Addr() == nil || unixListener.Addr().Network() != "unix" ||
		unixListener.Addr().String() != expectedPath {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	info, err := os.Lstat(expectedPath)
	if err != nil || info.Mode()&os.ModeType != os.ModeSocket || info.Mode().Perm() != expectedMode {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != expectedOwnerUID || stat.Nlink != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if err := unset(name); err != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	closeListener = false
	return unixListener, nil
}
