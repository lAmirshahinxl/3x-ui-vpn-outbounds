# Fork: VPN outbound extensions

This tree is based on [3x-ui](https://github.com/MHSanaei/3x-ui) with additional features:

- **WireGuard**: import `wg-quick` `.conf` → native Xray `wireguard` outbound
- **OpenVPN**: upload `.ovpn` → `openvpn-client@xui-<tag>` + local SOCKS (`microsocks`) → Xray `socks` outbound

Split tunnel is enforced on OpenVPN imports (`pull-filter ignore redirect-gateway`) so SSH and the panel stay on the default route.

## API (authenticated panel)

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/panel/xray/vpn-outbounds/` | List profiles |
| POST | `/panel/xray/vpn-outbounds/import-wireguard` | `tag`, `config`, optional `addRouting`, `inboundTags` JSON |
| POST | `/panel/xray/vpn-outbounds/import-openvpn` | `tag`, `config`, `username`, `password`, optional routing |
| POST | `/panel/xray/vpn-outbounds/:tag/enable` | Enable profile |
| POST | `/panel/xray/vpn-outbounds/:tag/disable` | Disable profile |
| POST | `/panel/xray/vpn-outbounds/:tag/test` | Health check |
| DELETE | `/panel/xray/vpn-outbounds/:tag` | Remove profile |

## Host requirements (Linux)

- `openvpn` (client)
- `microsocks` at `/usr/local/bin/microsocks`
- systemd units: `x-ui-socks@.service`, `x-ui-socks-start.sh` (installed with `install.sh`)

Profiles and env files: `/etc/x-ui/vpn-profiles/`

OpenVPN configs: `/etc/openvpn/client/xui-<tag>.conf`

SOCKS ports: `19001–19999`

## Upstream sync

```bash
git remote add upstream https://github.com/MHSanaei/3x-ui.git
git fetch upstream
git merge upstream/main
```

Licensed under GPL-3.0 (same as upstream).
