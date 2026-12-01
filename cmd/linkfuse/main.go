//go:build windows

// Command linkfuse is the LinkFuse client for Windows.
//
//	linkfuse up [-config client.json]   bond all connected adapters (needs admin)
//	linkfuse down [-config client.json] remove routes left by a crash
//	linkfuse status                     show the running client's links
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/YashLohiya11/linkfuse/internal/client"
	"github.com/YashLohiya11/linkfuse/internal/config"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/winnet"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	exe, _ := os.Executable()
	cfgPath := fs.String("config", filepath.Join(filepath.Dir(exe), "client.json"), "client config file")
	_ = fs.Parse(os.Args[2:])

	var err error
	switch cmd {
	case "up":
		err = up(*cfgPath)
	case "down":
		err = down(*cfgPath)
	case "status":
		var b []byte
		if b, err = os.ReadFile(statusFile()); err == nil {
			fmt.Print(string(b))
		} else if os.IsNotExist(err) {
			fmt.Println("linkfuse is not running")
			err = nil
		}
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: linkfuse up|down|status [-config client.json]")
	os.Exit(2)
}

func statusFile() string {
	return filepath.Join(os.Getenv("ProgramData"), "LinkFuse", "status.txt")
}

func loadConfig(path string) (config.Client, *net.UDPAddr, error) {
	cfg, err := config.LoadClient(path)
	if err != nil {
		return cfg, nil, fmt.Errorf("read %s: %w", path, err)
	}
	server, err := net.ResolveUDPAddr("udp4", cfg.Server)
	if err != nil {
		return cfg, nil, fmt.Errorf("server %q: %w", cfg.Server, err)
	}
	return cfg, server, nil
}

func needAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("linkfuse needs administrator rights: right-click PowerShell, choose \"Run as administrator\", and run it again")
	}
	return nil
}

func down(cfgPath string) error {
	if err := needAdmin(); err != nil {
		return err
	}
	_, server, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	_ = os.Remove(statusFile())
	return winnet.RemoveStaleHostRoutes(netip.MustParseAddr(server.IP.String()))
}

func up(cfgPath string) error {
	if err := needAdmin(); err != nil {
		return err
	}
	cfg, server, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	psk, err := config.PSKBytes(cfg.PSK)
	if err != nil {
		return err
	}
	tunAddr, err := netip.ParsePrefix(cfg.TunAddr)
	if err != nil {
		return err
	}
	var dns []netip.Addr
	for _, d := range cfg.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			dns = append(dns, a)
		}
	}
	serverIP := netip.MustParseAddr(server.IP.String())

	// Clean up after any earlier crash, then find the adapters to bond.
	if err := winnet.RemoveStaleHostRoutes(serverIP); err != nil {
		return err
	}
	all, err := winnet.Adapters()
	if err != nil {
		return err
	}
	adapters := winnet.Usable(all, 0)
	if len(adapters) == 0 {
		return fmt.Errorf("no connected network adapters with internet access found")
	}

	dev, err := tun.CreateTUN("LinkFuse", proto.MaxIPPacket)
	if err != nil {
		return fmt.Errorf("create the LinkFuse adapter (is wintun.dll next to linkfuse.exe?): %w", err)
	}
	defer dev.Close() // removes the adapter and its routes
	luid := dev.(*tun.NativeTun).LUID()

	undoRoutes, err := winnet.AddHostRoutes(serverIP, adapters)
	if err != nil {
		return err
	}
	defer undoRoutes()

	cli, err := client.New(client.Config{PSK: psk, Server: server}, dev)
	if err != nil {
		return err
	}
	ids := make(map[uint32]uint8) // adapter index -> link id
	addrs := make(map[uint32]netip.Addr)
	for i, a := range adapters {
		c, err := winnet.BoundSocket(a)
		if err != nil {
			return fmt.Errorf("socket on %s: %w", a.Name, err)
		}
		ids[a.Index], addrs[a.Index] = uint8(i), a.Addr
		cli.AddLink(client.Link{ID: uint8(i), Conn: c, Name: a.Name})
	}
	if err := winnet.SetupTunnel(luid, tunAddr, dns); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_ = os.MkdirAll(filepath.Dir(statusFile()), 0o755)
	defer os.Remove(statusFile())
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = os.WriteFile(statusFile(), []byte(time.Now().Format("15:04:05 ")+cli.StatusLine()+"\n"), 0o644)
				// An adapter that got a new address (e.g. the phone's) gets a
				// new socket on the same link.
				if all, err := winnet.Adapters(); err == nil {
					for _, a := range winnet.Usable(all, luid) {
						id, known := ids[a.Index]
						if !known || addrs[a.Index] == a.Addr {
							continue
						}
						if c, err := winnet.BoundSocket(a); err == nil {
							addrs[a.Index] = a.Addr
							cli.AddLink(client.Link{ID: id, Conn: c, Name: a.Name})
						}
					}
				}
			}
		}
	}()
	log.Printf("linkfuse: up with %d link(s) to %v; press Ctrl+C to stop", len(adapters), server)
	err = cli.Run(ctx)
	log.Print("linkfuse: stopping, removing routes")
	if ctx.Err() != nil {
		return nil
	}
	return err
}
