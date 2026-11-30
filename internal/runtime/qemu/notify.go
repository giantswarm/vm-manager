package qemu

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

const (
	NotifyPort        = 4711
	notifyMaxBytes    = 64 * 1024
	notifyReadTimeout = 5 * time.Second
)

func NotifyCredential() string { return fmt.Sprintf("vsock-stream:2:%d", NotifyPort) }

// Notification is one sd_notify message a guest sent to the
// vmm.notify_socket address.
type Notification struct {
	// Fields are the KEY=VALUE lines of the message, last value per key.
	Fields map[string]string
}

// Ready is READY=1: the guest's service manager finished booting.
func (n Notification) Ready() bool { return n.Fields["READY"] == "1" }

// Status is the STATUS= text, if any.
func (n Notification) Status() string { return n.Fields["STATUS"] }

// ParseNotify parses the sd_notify wire format: newline-separated KEY=VALUE
// assignments. Lines without "=" or with an empty key are ignored; a key
// repeated later wins.
func ParseNotify(data []byte) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			continue
		}
		fields[key] = value
	}
	return fields
}

// NotifyListener receives one guest's sd_notify stream messages.
type NotifyListener struct {
	ln       *net.UnixListener
	path     string
	user     *proc.Identity
	log      *slog.Logger
	messages chan Notification
	wg       sync.WaitGroup
	once     sync.Once
}

func ListenNotify(runDir string, user *proc.Identity, log *slog.Logger) (*NotifyListener, error) {
	path := fmt.Sprintf("%s_%d", VsockPath(runDir), NotifyPort)
	// Set permissions in the manager-owned VM directory. A process of the
	// VM's uid can replace names inside run/ while vm-manager is binding.
	stage := filepath.Join(filepath.Dir(runDir), ".notify.sock")
	if err := os.Remove(stage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stage, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(stage) }()
	if user != nil {
		err = os.Chown(stage, int(user.UID), int(user.GID))
	}
	if err == nil {
		err = os.Chmod(stage, 0o600)
	}
	if err == nil {
		err = os.Rename(stage, path) // atomically replaces a stale listener
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	if log == nil {
		log = slog.Default()
	}
	l := &NotifyListener{ln: ln, path: path, user: user, log: log.With("socket", path), messages: make(chan Notification, 16)}
	l.wg.Add(1)
	go l.accept()
	return l, nil
}

func (l *NotifyListener) Messages() <-chan Notification { return l.messages }

func (l *NotifyListener) Close() {
	l.once.Do(func() {
		_ = l.ln.Close()
		l.wg.Wait()
		close(l.messages)
		_ = os.Remove(l.path)
	})
}

func (l *NotifyListener) accept() {
	defer l.wg.Done()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			l.log.Warn("notify accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		l.wg.Add(1)
		go l.handle(c)
	}
}

func (l *NotifyListener) handle(c net.Conn) {
	defer l.wg.Done()
	defer func() { _ = c.Close() }()
	if err := l.user.VerifyPeer(c); err != nil {
		l.log.Warn("notify peer refused", "err", err)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(notifyReadTimeout))
	data, err := io.ReadAll(io.LimitReader(c, notifyMaxBytes+1))
	if err != nil || len(data) > notifyMaxBytes {
		return
	}
	select {
	case l.messages <- Notification{Fields: ParseNotify(data)}:
	default:
		l.log.Warn("notification dropped, subscriber not reading")
	}
}
