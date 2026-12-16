package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Resolver maps a submitting uid (or a sender domain, as a fallback) to a
// Hestia user name.
type Resolver struct {
	RunDir    string
	AdminFile string

	mu    sync.Mutex
	cache map[string]cacheItem
}

type cacheItem struct {
	value string
	exp   time.Time
}

func NewResolver(runDir, adminFile string) *Resolver {
	return &Resolver{RunDir: runDir, AdminFile: adminFile, cache: map[string]cacheItem{}}
}

func (r *Resolver) cacheGet(key string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if it, ok := r.cache[key]; ok && time.Now().Before(it.exp) {
		return it.value, true
	}
	return "", false
}

func (r *Resolver) cachePut(key, val string, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache[key] = cacheItem{value: val, exp: time.Now().Add(ttl)}
}

// Admin returns the Hestia admin username (root and panel mail go there).
func (r *Resolver) Admin() string {
	b, err := os.ReadFile(r.AdminFile)
	if err == nil {
		if s := strings.TrimSpace(string(b)); s != "" && validUser(s) {
			return s
		}
	}
	return "admin"
}

func validUser(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i, c := range s {
		if i == 0 && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// UserForUID maps a local uid to a Hestia user. System accounts that should
// land in a mailbox (root, the panel's php-fpm user) map to the admin user.
func (r *Resolver) UserForUID(uid int) (string, error) {
	key := "uid:" + strconv.Itoa(uid)
	if v, ok := r.cacheGet(key); ok {
		if v == "" {
			return "", fmt.Errorf("uid %d has no mailbox", uid)
		}
		return v, nil
	}
	name := r.lookupUID(uid)
	r.cachePut(key, name, 5*time.Minute)
	if name == "" {
		return "", fmt.Errorf("uid %d has no mailbox", uid)
	}
	return name, nil
}

func (r *Resolver) lookupUID(uid int) string {
	if uid == 0 {
		return r.Admin()
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return ""
	}
	switch u.Username {
	case "hestiaweb", "hestiamail":
		return r.Admin()
	}
	// Hestia users live under /home/<name> and have a Hestia data folder.
	if strings.HasPrefix(u.HomeDir, "/home/") {
		if st, err := os.Stat(u.HomeDir); err == nil && st.IsDir() {
			if hst, herr := os.Stat("/usr/local/hestia/data/users/" + u.Username); herr == nil && hst.IsDir() {
				return u.Username
			}
		}
	}
	return ""
}

// UserForDomain resolves a fallback sender domain through Hestia's CLI. Used
// only when the submitting uid cannot be attributed (e.g. a container).
func (r *Resolver) UserForDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || len(domain) > 253 {
		return ""
	}
	for _, c := range domain {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return ""
		}
	}
	key := "dom:" + domain
	if v, ok := r.cacheGet(key); ok {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/local/hestia/bin/v-search-domain-owner", domain, "web").Output()
	owner := ""
	if err == nil {
		o := strings.TrimSpace(string(out))
		if validUser(o) {
			if st, serr := os.Stat("/home/" + o); serr == nil && st.IsDir() {
				owner = o
			}
		}
	}
	r.cachePut(key, owner, time.Minute)
	return owner
}

// UIDFromUnixConn reads SO_PEERCRED from a unix socket connection.
func UIDFromUnixConn(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix socket")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	var uid int
	var gerr error
	err = rc.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if e != nil {
			gerr = e
			return
		}
		uid = int(cred.Uid)
	})
	if err != nil {
		return -1, err
	}
	if gerr != nil {
		return -1, gerr
	}
	return uid, nil
}

// UIDFromLoopbackTCP finds the uid of the local process that owns the client
// side of a loopback TCP connection by matching the 4-tuple in /proc/net/tcp*
// and then locating the socket inode in /proc/*/fd.
func UIDFromLoopbackTCP(client, server *net.TCPAddr) (int, error) {
	if client == nil || server == nil {
		return -1, errors.New("missing tcp addresses")
	}
	if !client.IP.IsLoopback() || !server.IP.IsLoopback() {
		return -1, errors.New("not a loopback connection")
	}
	inode, err := findSocketInode(client.Port, server.Port)
	if err != nil {
		return -1, err
	}
	return uidForSocketInode(inode)
}

func findSocketInode(clientPort, serverPort int) (string, error) {
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			// state 01 = ESTABLISHED
			if fields[3] != "01" {
				continue
			}
			lp, err1 := hexPort(fields[1])
			rp, err2 := hexPort(fields[2])
			if err1 != nil || err2 != nil {
				continue
			}
			if lp == clientPort && rp == serverPort {
				f.Close()
				return fields[9], nil
			}
		}
		f.Close()
	}
	return "", errors.New("socket not found in /proc/net/tcp")
}

func hexPort(addr string) (int, error) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return 0, errors.New("bad address")
	}
	v, err := strconv.ParseUint(addr[i+1:], 16, 16)
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

func uidForSocketInode(inode string) (int, error) {
	target := "socket:[" + inode + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return -1, err
	}
	for _, p := range procs {
		pid := p.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", pid, "fd", fd.Name()))
			if err != nil || link != target {
				continue
			}
			fi, err := os.Stat(filepath.Join("/proc", pid))
			if err != nil {
				continue
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				return int(st.Uid), nil
			}
		}
	}
	return -1, errors.New("socket owner not found")
}
