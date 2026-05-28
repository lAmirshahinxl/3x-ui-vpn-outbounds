package service

import (
	"bufio"
	"fmt"
	"strings"
)

// WGQuickConfig holds parsed wg-quick fields.
type WGQuickConfig struct {
	PrivateKey           string
	Address              []string
	DNS                  []string
	MTU                  int
	Peers                []WGPeer
}

type WGPeer struct {
	PublicKey           string
	Endpoint            string
	AllowedIPs          []string
	PersistentKeepalive int
}

// ParseWGQuick parses a wg-quick / WireGuard .conf file.
func ParseWGQuick(content string) (*WGQuickConfig, error) {
	cfg := &WGQuickConfig{}
	var section string
	var peer *WGPeer

	flushPeer := func() {
		if peer != nil && peer.PublicKey != "" {
			cfg.Peers = append(cfg.Peers, *peer)
		}
		peer = nil
	}

	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushPeer()
			section = strings.ToLower(strings.Trim(line, "[]"))
			if section == "peer" {
				peer = &WGPeer{}
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch section {
		case "interface":
			switch strings.ToLower(key) {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				cfg.Address = append(cfg.Address, splitList(val)...)
			case "dns":
				cfg.DNS = append(cfg.DNS, splitList(val)...)
			case "mtu":
				fmt.Sscanf(val, "%d", &cfg.MTU)
			}
		case "peer":
			if peer == nil {
				peer = &WGPeer{}
			}
			switch strings.ToLower(key) {
			case "publickey":
				peer.PublicKey = val
			case "endpoint":
				peer.Endpoint = val
			case "allowedips":
				peer.AllowedIPs = append(peer.AllowedIPs, splitList(val)...)
			case "persistentkeepalive":
				fmt.Sscanf(val, "%d", &peer.PersistentKeepalive)
			}
		}
	}
	flushPeer()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cfg.PrivateKey == "" {
		return nil, fmt.Errorf("wireguard config missing PrivateKey")
	}
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("wireguard config missing [Peer]")
	}
	for i := range cfg.Peers {
		if cfg.Peers[i].PublicKey == "" {
			return nil, fmt.Errorf("peer %d missing PublicKey", i+1)
		}
		if len(cfg.Peers[i].AllowedIPs) == 0 {
			cfg.Peers[i].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		}
	}
	return cfg, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// BuildWireguardOutbound builds an Xray wireguard outbound map from parsed config.
func BuildWireguardOutbound(tag string, wg *WGQuickConfig) map[string]any {
	peers := make([]map[string]any, 0, len(wg.Peers))
	for _, p := range wg.Peers {
		pm := map[string]any{
			"publicKey":  p.PublicKey,
			"allowedIPs": p.AllowedIPs,
		}
		if p.Endpoint != "" {
			pm["endpoint"] = p.Endpoint
		}
		if p.PersistentKeepalive > 0 {
			pm["keepAlive"] = p.PersistentKeepalive
		}
		peers = append(peers, pm)
	}
	settings := map[string]any{
		"secretKey": wg.PrivateKey,
		"address":   wg.Address,
		"peers":     peers,
	}
	if len(wg.DNS) > 0 {
		settings["dns"] = wg.DNS
	}
	if wg.MTU > 0 {
		settings["mtu"] = wg.MTU
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "wireguard",
		"settings": settings,
	}
}
