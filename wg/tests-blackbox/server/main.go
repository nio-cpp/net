// The peer for the blackbox tests: a WireGuard device of wireguard-go over gVisor's netstack, so it needs neither
// root nor a TUN device. Its address in the tunnel answers pings by the netstack itself.
//
// Prints "ready port=<udp port>" once it listens, runs until SIGINT or SIGTERM.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// keys come in base64 as WireGuard writes them, the configuration protocol wants hex
func hexKey(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		log.Fatalf("bad key %q", b64)
	}
	return hex.EncodeToString(raw)
}

func main() {
	privateKey := flag.String("private-key", "", "the server's private key, base64")
	peerKey := flag.String("peer-public-key", "", "the client's public key, base64")
	port := flag.Int("port", 0, "UDP port, 0 for any free one")
	address := flag.String("address", "10.0.0.1", "the server's address in the tunnel")
	peerAddress := flag.String("peer-address", "10.0.0.2", "the client's address in the tunnel")
	verbose := flag.Bool("verbose", false, "log the device")
	flag.Parse()

	tunDevice, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(*address)}, nil, 1420)
	if err != nil {
		log.Fatalf("netstack: %v", err)
	}
	// the log goes to stderr: stdout is for "ready" only
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: log.New(os.Stderr, "server: ", log.LstdFlags).Printf}
	if *verbose {
		logger.Verbosef = log.New(os.Stderr, "server: ", log.LstdFlags).Printf
	}
	dev := device.NewDevice(tunDevice, conn.NewDefaultBind(), logger)

	config := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hexKey(*privateKey), *port, hexKey(*peerKey), *peerAddress)
	if err := dev.IpcSet(config); err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := dev.Up(); err != nil {
		log.Fatalf("up: %v", err)
	}

	// the port the device really listens on, also when it was 0
	state, err := dev.IpcGet()
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	listenPort := ""
	for _, line := range strings.Split(state, "\n") {
		if value, found := strings.CutPrefix(line, "listen_port="); found {
			listenPort = value
		}
	}
	// before "ready": a test may stop the server right after it
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)

	fmt.Printf("ready port=%s\n", listenPort)
	os.Stdout.Sync()
	<-signals
	dev.Close()
}
