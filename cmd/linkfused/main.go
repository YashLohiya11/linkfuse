// Command linkfused is the LinkFuse relay server (Linux).
//
//	linkfused -genconfig -server-ip 203.0.113.7 -config /etc/linkfuse/server.json > client.json
//	linkfused -config /etc/linkfuse/server.json
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/YashLohiya11/linkfuse/internal/config"
	"github.com/YashLohiya11/linkfuse/internal/proto"
	"github.com/YashLohiya11/linkfuse/internal/server"
)

const tunName = "lf0"

func main() {
	cfgPath := flag.String("config", "/etc/linkfuse/server.json", "server config file")
	gen := flag.Bool("genconfig", false, "write a new server config (new key) and print the matching client config")
	serverIP := flag.String("server-ip", "", "public IP clients connect to (with -genconfig)")
	flag.Parse()

	if *gen {
		if *serverIP == "" {
			log.Fatal("-genconfig needs -server-ip")
		}
		s, c, err := config.Generate(*serverIP)
		if err != nil {
			log.Fatal(err)
		}
		if err := config.Save(*cfgPath, s); err != nil {
			log.Fatal(err)
		}
		out, _ := json.MarshalIndent(c, "", "  ")
		fmt.Println(string(out))
		return
	}
	if err := run(*cfgPath); err != nil {
		log.Fatal(err)
	}
}

func run(cfgPath string) error {
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		return err
	}
	psk, err := config.PSKBytes(cfg.PSK)
	if err != nil {
		return err
	}
	dev, err := tun.CreateTUN(tunName, proto.MaxIPPacket)
	if err != nil {
		return fmt.Errorf("create %s: %w", tunName, err)
	}
	defer dev.Close()
	for _, args := range [][]string{
		{"addr", "replace", cfg.TunAddr, "dev", tunName},
		{"link", "set", tunName, "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %v: %v: %s", args, err, out)
		}
	}
	srv, err := server.New(psk, dev)
	if err != nil {
		return err
	}
	conn, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		return err
	}
	defer conn.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				id, links := srv.Status()
				if id == 0 {
					continue
				}
				s := fmt.Sprintf("session %08x:", id)
				for _, l := range links {
					s += fmt.Sprintf(" [link %d alive=%v rtt=%v rate=%.1fMbit/s loss=%.0f%% sent=%dMB tx=%d rx=%d]",
						l.ID, l.Alive, l.RTT.Round(time.Millisecond), l.RateBps*8/1e6, l.Loss*100, l.BytesSent>>20, l.PacketsSent, l.PacketsRecv)
				}
				log.Print(s)
			}
		}
	}()
	log.Printf("linkfused: listening on %s, tunnel %s %s", conn.LocalAddr(), tunName, cfg.TunAddr)
	go func() { <-ctx.Done(); conn.Close() }()
	if err := srv.Serve(ctx, conn); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
