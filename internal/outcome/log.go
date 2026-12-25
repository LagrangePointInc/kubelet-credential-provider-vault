package outcome

import (
	"net"
	"os"
	"strconv"
	"time"
)

// Name is the program's name in the machine's log.
const Name = "kubelet-credential-provider-vault"

var priorities = map[Kind]string{Served: "<30>", Down: "<28>", Refused: "<27>"} // daemon: info, warning, err

// Log writes the run's line to the machine's own log: the datagram socket at
// path, which journald and syslog daemons read (usually /dev/log). It reports
// whether the line was taken. It does not wait beyond the instant until.
func (o Outcome) Log(path string, until time.Time) bool {
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	_ = c.SetWriteDeadline(until)
	_, err = c.Write([]byte(priorities[o.Reason.Kind()] + Name + "[" + strconv.Itoa(os.Getpid()) + "]: " + o.Line()))
	return err == nil
}
