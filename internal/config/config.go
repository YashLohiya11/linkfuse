// Package config reads and writes server.json and client.json.
package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"

	"github.com/YashLohiya11/linkfuse/internal/crypto"
)

// Defaults from the design.
const (
	Port          = "51820"
	ServerTunAddr = "10.77.0.1/24"
	ClientTunAddr = "10.77.0.2/24"
)

// Server is server.json.
type Server struct {
	Listen  string `json:"listen"`
	PSK     string `json:"psk"` // base64, 32 bytes
	TunAddr string `json:"tun_addr"`
}

// Client is client.json.
type Client struct {
	Server  string   `json:"server"` // host:port
	PSK     string   `json:"psk"`
	TunAddr string   `json:"tun_addr"`
	DNS     []string `json:"dns"`
}

// Generate makes a matching server and client config with a new key.
func Generate(serverIP string) (Server, Client, error) {
	k, err := crypto.GeneratePSK()
	if err != nil {
		return Server{}, Client{}, err
	}
	psk := base64.StdEncoding.EncodeToString(k[:])
	return Server{Listen: ":" + Port, PSK: psk, TunAddr: ServerTunAddr},
		Client{Server: net.JoinHostPort(serverIP, Port), PSK: psk, TunAddr: ClientTunAddr, DNS: []string{"1.1.1.1", "8.8.8.8"}},
		nil
}

// Save writes v as indented JSON, readable only by its owner.
func Save(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// LoadServer reads server.json.
func LoadServer(path string) (Server, error) {
	var s Server
	return s, load(path, &s)
}

// LoadClient reads client.json.
func LoadClient(path string) (Client, error) {
	var c Client
	return c, load(path, &c)
}

func load(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// PSKBytes decodes a base64 pre-shared key, which must be 32 bytes.
func PSKBytes(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return k, err
	}
	if len(b) != 32 {
		return k, errors.New("config: psk must be 32 bytes")
	}
	copy(k[:], b)
	return k, nil
}
