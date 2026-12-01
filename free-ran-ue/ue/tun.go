package ue

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"

	"github.com/songgao/water"
)

func bringUpUeTunnelDevice(ueTunnelDeviceName string, ip string) (*water.Interface, error) {
	tunCfg := water.Config{
		DeviceType: water.TUN,
	}
	tunCfg.Name = ueTunnelDeviceName

	tun, err := water.New(tunCfg)
	if err != nil {
		return nil, fmt.Errorf("error creating tunnel device: %v", err)
	}
	device, err := net.InterfaceByName(ueTunnelDeviceName)
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	table := strconv.Itoa(100000 + device.Index)

	cmds := [][]string{
		{"ip", "addr", "add", fmt.Sprintf("%s/32", ip), "dev", ueTunnelDeviceName},
		{"ip", "link", "set", "dev", ueTunnelDeviceName, "up"},
		// Source routing keeps replies and explicitly sourced traffic on the
		// matching session. The main-table route also supports ping -I <TUN>.
		{"ip", "route", "add", "default", "dev", ueTunnelDeviceName, "table", table},
		{"ip", "rule", "add", "priority", table, "from", ip + "/32", "table", table},
		{"ip", "route", "add", "default", "dev", ueTunnelDeviceName, "metric", table},
	}

	for _, cmd := range cmds {
		if err := exec.Command(cmd[0], cmd[1:]...).Run(); err != nil {
			_ = cleanupTunRouting(ueTunnelDeviceName)
			_ = tun.Close()
			return nil, fmt.Errorf("error bringing up tunnel device: %v", err)
		}
	}

	return tun, nil
}

func bringDownUeTunnelDevice(ueTunnelDeviceName string) error {
	if err := cleanupTunRouting(ueTunnelDeviceName); err != nil {
		return err
	}
	cmds := [][]string{
		{"ip", "link", "set", "dev", ueTunnelDeviceName, "down"},
		{"ip", "addr", "flush", "dev", ueTunnelDeviceName},
		{"ip", "link", "delete", "dev", ueTunnelDeviceName},
	}

	for _, cmd := range cmds {
		if err := exec.Command(cmd[0], cmd[1:]...).Run(); err != nil {
			return fmt.Errorf("error bringing down tunnel device: %v", err)
		}
	}

	return nil
}

func cleanupTunRouting(name string) error {
	device, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	} // Already removed with the non-persistent TUN.
	table := strconv.Itoa(100000 + device.Index)
	// The rule may not exist when setup failed before it was installed.
	_ = exec.Command("ip", "rule", "del", "priority", table, "table", table).Run()
	if err := exec.Command("ip", "route", "flush", "table", table).Run(); err != nil {
		return fmt.Errorf("clean up TUN %s routing: %w", name, err)
	}
	return nil
}
