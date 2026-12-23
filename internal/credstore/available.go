package credstore

import (
	"fmt"
	"io/fs"
	"strings"
)

// checkDBus refuses a host without a usable D-Bus session bus. go-keyring's
// Secret Service backend would otherwise fail with an untyped error, or godbus
// would launch a bus with dbus-launch. It mirrors godbus's address lookup: an
// explicit DBUS_SESSION_BUS_ADDRESS, unless it asks for autolaunch (godbus
// then runs dbus-launch), else the /run/user/<uid>/bus socket godbus
// discovers. Anything else would end in an autolaunch, so it is refused.
func checkDBus(getenv func(string) string, stat func(string) (fs.FileInfo, error), uid int) error {
	if addr := getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" && !strings.HasPrefix(addr, "autolaunch:") {
		return nil
	}
	if fi, err := stat(fmt.Sprintf("/run/user/%d/bus", uid)); err == nil && fi.Mode().Type() == fs.ModeSocket {
		return nil
	}
	return fmt.Errorf("no D-Bus session bus for the Secret Service keychain (%s)", linuxHint)
}

// checkSecurity refuses a host without the macOS security tool, which
// go-keyring drives.
func checkSecurity(stat func(string) (fs.FileInfo, error)) error {
	if fi, err := stat(securityPath); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is missing, so the keychain cannot be used (%s)", securityPath, darwinHint)
	}
	return nil
}

const (
	securityPath = "/usr/bin/security"
	linuxHint    = "a Secret Service provider such as gnome-keyring or KWallet must run in the desktop session; or use secrets.env"
	darwinHint   = "the login keychain must be unlocked; or use secrets.env"
)
