package service

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/config"
	"github.com/mhsanaei/3x-ui/v3/database"
	"github.com/mhsanaei/3x-ui/v3/database/model"
	"github.com/mhsanaei/3x-ui/v3/util/common"
)

const (
	vpnProfilesSubdir = "vpn-profiles"
	vpnSocksPortMin   = 19001
	vpnSocksPortMax   = 19999
	openvpnClientDir  = "/etc/openvpn/client"
)

var tagSanitizer = regexp.MustCompile(`[^a-z0-9-]+`)

// VpnProfileService manages WireGuard imports and OpenVPN+SOCKS egress profiles.
type VpnProfileService struct {
	SettingService
	XraySettingService
	XrayService
}

// VpnProfileView is returned to the frontend.
type VpnProfileView struct {
	Tag        string         `json:"tag"`
	Type       string         `json:"type"`
	Enabled    bool           `json:"enabled"`
	ConfigPath string         `json:"configPath"`
	SocksPort  int            `json:"socksPort"`
	TunName    string         `json:"tunName"`
	Meta       map[string]any `json:"meta"`
	OpenVPNUp  bool           `json:"openvpnUp"`
	SocksUp    bool           `json:"socksUp"`
	TunIP      string         `json:"tunIp"`
}

func vpnProfilesDir() string {
	return filepath.Join(config.GetDBFolderPath(), vpnProfilesSubdir)
}

func openvpnUnitName(tag string) string {
	return "xui-" + tag
}

func openvpnConfPath(tag string) string {
	return filepath.Join(openvpnClientDir, openvpnUnitName(tag)+".conf")
}

func openvpnAuthPath(tag string) string {
	return filepath.Join(openvpnClientDir, openvpnUnitName(tag)+".auth")
}

func tunDevName(tag string) string {
	// Linux interface names are limited to 15 characters.
	t := tag
	if len(t) > 7 {
		t = t[:7]
	}
	return "tun-xui-" + t
}

// SanitizeVpnTag normalizes a user tag to lowercase alphanumeric + hyphen.
func SanitizeVpnTag(tag string) (string, error) {
	tag = strings.TrimSpace(strings.ToLower(tag))
	tag = tagSanitizer.ReplaceAllString(tag, "-")
	tag = strings.Trim(tag, "-")
	if tag == "" || len(tag) > 20 {
		return "", common.NewError("invalid profile tag (a-z, 0-9, hyphen, max 20 chars)")
	}
	reserved := map[string]bool{
		"direct": true, "blocked": true, "api": true, "freedom": true, "blackhole": true,
	}
	if reserved[tag] {
		return "", common.NewError("tag is reserved")
	}
	return tag, nil
}

func outboundTagFor(p *model.VpnOutboundProfile) string {
	if p.Type == model.VpnTypeOpenVPN {
		return "ovpn-" + p.Tag
	}
	return "wg-" + p.Tag
}

func (s *VpnProfileService) ListProfiles() ([]VpnProfileView, error) {
	var rows []model.VpnOutboundProfile
	if err := database.GetDB().Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]VpnProfileView, 0, len(rows))
	for i := range rows {
		v, err := s.profileView(&rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, nil
}

func (s *VpnProfileService) profileView(p *model.VpnOutboundProfile) (*VpnProfileView, error) {
	meta := map[string]any{}
	if p.MetaJSON != "" {
		_ = json.Unmarshal([]byte(p.MetaJSON), &meta)
	}
	v := &VpnProfileView{
		Tag:        p.Tag,
		Type:       p.Type,
		Enabled:    p.Enabled,
		ConfigPath: p.ConfigPath,
		SocksPort:  p.SocksPort,
		TunName:    p.TunName,
		Meta:       meta,
	}
	if p.Type == model.VpnTypeOpenVPN && runtime.GOOS == "linux" {
		unit := openvpnUnitName(p.Tag)
		v.OpenVPNUp = systemdActive("openvpn-client@" + unit)
		v.SocksUp = systemdActive("x-ui-socks@" + p.Tag)
		if ip := tunIPv4(p.TunName); ip != "" {
			v.TunIP = ip
		}
	}
	return v, nil
}

func (s *VpnProfileService) ImportWireguard(tag, confText string, addRouting bool, inboundTags []string) (*VpnProfileView, error) {
	tag, err := SanitizeVpnTag(tag)
	if err != nil {
		return nil, err
	}
	wg, err := ParseWGQuick(confText)
	if err != nil {
		return nil, err
	}
	outTag := "wg-" + tag
	if err := s.ensureProfileDir(); err != nil {
		return nil, err
	}
	confPath := filepath.Join(vpnProfilesDir(), tag+".conf")
	if err := os.WriteFile(confPath, []byte(confText), 0o600); err != nil {
		return nil, err
	}
	meta := map[string]any{"endpoint": ""}
	if len(wg.Peers) > 0 {
		meta["endpoint"] = wg.Peers[0].Endpoint
		meta["publicKey"] = wg.Peers[0].PublicKey
	}
	metaBytes, _ := json.Marshal(meta)

	prof := &model.VpnOutboundProfile{
		Tag:        tag,
		Type:       model.VpnTypeWireguard,
		Enabled:    true,
		ConfigPath: confPath,
		MetaJSON:   string(metaBytes),
	}
	if err := s.upsertProfile(prof); err != nil {
		return nil, err
	}
	outbound := BuildWireguardOutbound(outTag, wg)
	if err := s.mergeOutbound(outTag, outbound, addRouting, inboundTags); err != nil {
		return nil, err
	}
	s.XrayService.SetToNeedRestart()
	return s.profileView(prof)
}

type ImportOpenVPNRequest struct {
	Tag      string
	OvpnText string
	Username string
	Password string
}

func (s *VpnProfileService) ImportOpenVPN(req ImportOpenVPNRequest, addRouting bool, inboundTags []string) (*VpnProfileView, error) {
	tag, err := SanitizeVpnTag(req.Tag)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.OvpnText) == "" {
		return nil, common.NewError("empty .ovpn content")
	}
	if runtime.GOOS != "linux" {
		return nil, common.NewError("openvpn profiles are only supported on linux servers")
	}
	if err := s.ensureProfileDir(); err != nil {
		return nil, err
	}
	socksPort, err := s.allocateSocksPort(tag)
	if err != nil {
		return nil, err
	}
	tun := tunDevName(tag)
	unit := openvpnUnitName(tag)
	normalized, remote, err := normalizeOpenVPN(req.OvpnText, tun, tag, req.Username, req.Password)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(openvpnClientDir, 0o755); err != nil {
		return nil, err
	}
	ovpnStored := filepath.Join(vpnProfilesDir(), tag+".ovpn")
	if err := os.WriteFile(ovpnStored, []byte(req.OvpnText), 0o600); err != nil {
		return nil, err
	}
	confPath := openvpnConfPath(tag)
	if err := os.WriteFile(confPath, normalized, 0o600); err != nil {
		return nil, err
	}
	if req.Username != "" {
		authPath := openvpnAuthPath(tag)
		authBody := req.Username + "\n" + req.Password + "\n"
		if err := os.WriteFile(authPath, []byte(authBody), 0o600); err != nil {
			return nil, err
		}
	}
	meta := map[string]any{"remote": remote, "unit": unit, "socksPort": socksPort}
	metaBytes, _ := json.Marshal(meta)

	prof := &model.VpnOutboundProfile{
		Tag:        tag,
		Type:       model.VpnTypeOpenVPN,
		Enabled:    true,
		ConfigPath: confPath,
		SocksPort:  socksPort,
		TunName:    tun,
		MetaJSON:   string(metaBytes),
	}
	if err := s.upsertProfile(prof); err != nil {
		return nil, err
	}
	outTag := outboundTagFor(prof)
	socksOutbound := map[string]any{
		"tag":      outTag,
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []map[string]any{{
				"address": "127.0.0.1",
				"port":    socksPort,
			}},
		},
	}
	if err := s.mergeOutbound(outTag, socksOutbound, addRouting, inboundTags); err != nil {
		return nil, err
	}
	if err := s.startOpenVPNStack(tag, socksPort, tun); err != nil {
		return nil, err
	}
	s.XrayService.SetToNeedRestart()
	return s.profileView(prof)
}

func (s *VpnProfileService) SetEnabled(tag string, enabled bool) (*VpnProfileView, error) {
	prof, err := s.getProfile(tag)
	if err != nil {
		return nil, err
	}
	prof.Enabled = enabled
	if err := database.GetDB().Save(prof).Error; err != nil {
		return nil, err
	}
	if prof.Type == model.VpnTypeOpenVPN && runtime.GOOS == "linux" {
		if enabled {
			if err := s.startOpenVPNStack(prof.Tag, prof.SocksPort, prof.TunName); err != nil {
				return nil, err
			}
		} else {
			s.stopOpenVPNStack(prof.Tag)
		}
	}
	outTag := outboundTagFor(prof)
	if enabled {
		if err := s.ensureOutboundInTemplate(prof, outTag); err != nil {
			return nil, err
		}
	} else {
		_ = s.removeOutboundFromTemplate(outTag)
	}
	s.XrayService.SetToNeedRestart()
	return s.profileView(prof)
}

func (s *VpnProfileService) DeleteProfile(tag string) error {
	prof, err := s.getProfile(tag)
	if err != nil {
		return err
	}
	if prof.Type == model.VpnTypeOpenVPN && runtime.GOOS == "linux" {
		s.stopOpenVPNStack(prof.Tag)
	}
	_ = s.removeOutboundFromTemplate(outboundTagFor(prof))
	_ = os.Remove(prof.ConfigPath)
	_ = os.Remove(filepath.Join(vpnProfilesDir(), prof.Tag+".conf"))
	_ = os.Remove(filepath.Join(vpnProfilesDir(), prof.Tag+".ovpn"))
	if prof.Type == model.VpnTypeOpenVPN {
		_ = os.Remove(openvpnAuthPath(prof.Tag))
	}
	if err := database.GetDB().Delete(prof).Error; err != nil {
		return err
	}
	s.XrayService.SetToNeedRestart()
	return nil
}

func (s *VpnProfileService) TestProfile(tag string) (bool, string, error) {
	prof, err := s.getProfile(tag)
	if err != nil {
		return false, "", err
	}
	if prof.Type == model.VpnTypeOpenVPN {
		if !systemdActive("openvpn-client@" + openvpnUnitName(prof.Tag)) {
			return false, "openvpn not active", nil
		}
		testURL, _ := s.SettingService.GetXrayOutboundTestUrl()
		testURL, err = SanitizePublicHTTPURL(testURL, false)
		if err != nil {
			testURL = "https://www.google.com/generate_204"
		}
		cmd := exec.Command("curl", "-s", "-m", "12",
			"-x", fmt.Sprintf("socks5h://127.0.0.1:%d", prof.SocksPort),
			testURL, "-o", "/dev/null", "-w", "%{http_code}")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return false, string(out), nil
		}
		code := strings.TrimSpace(string(out))
		ok := code == "204" || code == "200"
		return ok, "HTTP " + code, nil
	}
	// wireguard: delegate to outbound test via template tag
	outTag := outboundTagFor(prof)
	tpl, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return false, "", err
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(tpl), &cfg); err != nil {
		return false, "", err
	}
	outbounds, _ := cfg["outbounds"].([]any)
	var target any
	for _, o := range outbounds {
		om, _ := o.(map[string]any)
		if om != nil && om["tag"] == outTag {
			target = om
			break
		}
	}
	if target == nil {
		return false, "outbound not in xray template", nil
	}
	obJSON, _ := json.Marshal(target)
	allJSON, _ := json.Marshal(outbounds)
	obs := OutboundService{}
	result, err := obs.TestOutbound(string(obJSON), "https://www.google.com/generate_204", string(allJSON), "http")
	if err != nil {
		return false, err.Error(), nil
	}
	return result.Success, fmt.Sprintf("delay %dms", result.Delay), nil
}

func (s *VpnProfileService) getProfile(tag string) (*model.VpnOutboundProfile, error) {
	tag, err := SanitizeVpnTag(tag)
	if err != nil {
		return nil, err
	}
	var prof model.VpnOutboundProfile
	if err := database.GetDB().Where("tag = ?", tag).First(&prof).Error; err != nil {
		return nil, common.NewError("profile not found: " + tag)
	}
	return &prof, nil
}

func (s *VpnProfileService) upsertProfile(prof *model.VpnOutboundProfile) error {
	var existing model.VpnOutboundProfile
	err := database.GetDB().Where("tag = ?", prof.Tag).First(&existing).Error
	if err == nil {
		prof.Id = existing.Id
		prof.CreatedAt = existing.CreatedAt
		return database.GetDB().Save(prof).Error
	}
	return database.GetDB().Create(prof).Error
}

func (s *VpnProfileService) ensureProfileDir() error {
	return os.MkdirAll(vpnProfilesDir(), 0o700)
}

func (s *VpnProfileService) allocateSocksPort(tag string) (int, error) {
	var used []int
	var rows []model.VpnOutboundProfile
	_ = database.GetDB().Find(&rows).Error
	for _, r := range rows {
		if r.SocksPort > 0 {
			used = append(used, r.SocksPort)
		}
	}
	for port := vpnSocksPortMin; port <= vpnSocksPortMax; port++ {
		if containsInt(used, port) {
			continue
		}
		if !portListening(port) {
			return port, nil
		}
	}
	return 0, common.NewError("no free socks port in range 19001-19999")
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func portListening(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return true
	}
	_ = ln.Close()
	return false
}

func (s *VpnProfileService) mergeOutbound(tag string, outbound map[string]any, addRouting bool, inboundTags []string) error {
	tpl, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(tpl), &cfg); err != nil {
		return err
	}
	outbounds, _ := cfg["outbounds"].([]any)
	if outbounds == nil {
		outbounds = []any{}
	}
	found := false
	for i, o := range outbounds {
		om, _ := o.(map[string]any)
		if om != nil && om["tag"] == tag {
			outbounds[i] = outbound
			found = true
			break
		}
	}
	if !found {
		outbounds = append(outbounds, outbound)
	}
	cfg["outbounds"] = outbounds

	if addRouting && len(inboundTags) > 0 {
		routing, _ := cfg["routing"].(map[string]any)
		if routing == nil {
			routing = map[string]any{}
		}
		rules, _ := routing["rules"].([]any)
		if rules == nil {
			rules = []any{}
		}
		// Remove prior foreign rule for same inbound tags
		filtered := make([]any, 0, len(rules))
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			if rm == nil {
				filtered = append(filtered, r)
				continue
			}
			if rm["outboundTag"] == tag {
				continue
			}
			filtered = append(filtered, r)
		}
		filtered = append(filtered, map[string]any{
			"type":        "field",
			"inboundTag":  inboundTags,
			"outboundTag": tag,
		})
		routing["rules"] = filtered
		cfg["routing"] = routing
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return s.XraySettingService.SaveXraySetting(string(raw))
}

func (s *VpnProfileService) removeOutboundFromTemplate(tag string) error {
	tpl, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(tpl), &cfg); err != nil {
		return err
	}
	outbounds, _ := cfg["outbounds"].([]any)
	filtered := make([]any, 0, len(outbounds))
	for _, o := range outbounds {
		om, _ := o.(map[string]any)
		if om != nil && om["tag"] == tag {
			continue
		}
		filtered = append(filtered, o)
	}
	cfg["outbounds"] = filtered
	routing, _ := cfg["routing"].(map[string]any)
	if routing != nil {
		rules, _ := routing["rules"].([]any)
		nr := make([]any, 0, len(rules))
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			if rm != nil && rm["outboundTag"] == tag {
				continue
			}
			nr = append(nr, r)
		}
		routing["rules"] = nr
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return s.XraySettingService.SaveXraySetting(string(raw))
}

func (s *VpnProfileService) ensureOutboundInTemplate(prof *model.VpnOutboundProfile, outTag string) error {
	if prof.Type == model.VpnTypeWireguard {
		data, err := os.ReadFile(prof.ConfigPath)
		if err != nil {
			return err
		}
		wg, err := ParseWGQuick(string(data))
		if err != nil {
			return err
		}
		return s.mergeOutbound(outTag, BuildWireguardOutbound(outTag, wg), false, nil)
	}
	return s.mergeOutbound(outTag, map[string]any{
		"tag":      outTag,
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []map[string]any{{
				"address": "127.0.0.1",
				"port":    prof.SocksPort,
			}},
		},
	}, false, nil)
}

func normalizeOpenVPN(ovpn, tunDev, tag, user, _ string) ([]byte, string, error) {
	tag = strings.TrimPrefix(tunDev, "tun-xui-")
	var out []string
	remote := ""
	inAuthBlock := false
	for _, line := range strings.Split(ovpn, "\n") {
		trim := strings.TrimSpace(line)
		low := strings.ToLower(trim)
		if inAuthBlock {
			if strings.HasPrefix(low, "</auth-user-pass>") {
				inAuthBlock = false
			}
			continue
		}
		if strings.HasPrefix(low, "<auth-user-pass>") {
			inAuthBlock = true
			continue
		}
		if strings.HasPrefix(low, "redirect-gateway") {
			continue
		}
		if strings.HasPrefix(low, "dev ") && !strings.HasPrefix(low, "dev-type") {
			out = append(out, "dev "+tunDev)
			continue
		}
		if strings.HasPrefix(low, "auth-user-pass") {
			continue
		}
		if strings.HasPrefix(low, "remote ") {
			parts := strings.Fields(trim)
			if len(parts) >= 3 {
				remote = parts[1] + ":" + parts[2]
			}
		}
		out = append(out, line)
	}
	body := strings.Join(out, "\n")
	if !strings.Contains(strings.ToLower(body), "client") {
		body = "client\n" + body
	}
	if !strings.Contains(strings.ToLower(body), "nobind") {
		body += "nobind\n"
	}
	if !strings.Contains(body, "pull-filter ignore") {
		body += "# x-ui: split tunnel — keep SSH/panel on default route\npull-filter ignore \"redirect-gateway\"\n"
	}
	if user != "" {
		body += "auth-user-pass " + openvpnAuthPath(tag) + "\n"
	}
	return []byte(body), remote, nil
}

func (s *VpnProfileService) startOpenVPNStack(tag string, socksPort int, tunName string) error {
	if err := installVpnSystemdUnits(); err != nil {
		return err
	}
	unit := openvpnUnitName(tag)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = exec.Command("systemctl", "enable", "openvpn-client@"+unit).Run()
	if out, err := exec.Command("systemctl", "restart", "openvpn-client@"+unit).CombinedOutput(); err != nil {
		return common.NewError("openvpn start failed: " + string(out))
	}
	// wait for tun
	if err := writeSocksEnvFile(tag, tunName, socksPort); err != nil {
		return err
	}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if tunIPv4(tunName) != "" {
			_ = exec.Command("systemctl", "enable", "x-ui-socks@"+tag).Run()
			if out, err := exec.Command("systemctl", "restart", "x-ui-socks@"+tag).CombinedOutput(); err != nil {
				return common.NewError("socks start failed: " + string(out))
			}
			return nil
		}
		time.Sleep(time.Second)
	}
	return common.NewError("timeout waiting for tunnel " + tunName)
}

func writeSocksEnvFile(tag, tunName string, port int) error {
	path := filepath.Join(config.GetDBFolderPath(), vpnProfilesSubdir, tag+".socks.env")
	body := fmt.Sprintf("TUN_DEV=%s\nSOCKS_PORT=%d\nBIND_IP=127.0.0.1\n", tunName, port)
	return os.WriteFile(path, []byte(body), 0o600)
}

func (s *VpnProfileService) stopOpenVPNStack(tag string) {
	unit := openvpnUnitName(tag)
	_ = exec.Command("systemctl", "stop", "x-ui-socks@"+tag).Run()
	_ = exec.Command("systemctl", "stop", "openvpn-client@"+unit).Run()
	_ = exec.Command("systemctl", "disable", "openvpn-client@"+unit).Run()
}

func systemdActive(unit string) bool {
	err := exec.Command("systemctl", "is-active", "--quiet", unit).Run()
	return err == nil
}

func tunIPv4(dev string) string {
	if dev == "" {
		return ""
	}
	out, err := exec.Command("ip", "-4", "-o", "addr", "show", "dev", dev).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "inet" && i+1 < len(fields) {
			ip := strings.Split(fields[i+1], "/")[0]
			return ip
		}
	}
	return ""
}

func installVpnSystemdUnits() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	destDir := "/etc/systemd/system"
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	candidates := []string{exeDir, "/usr/local/x-ui", "."}
	installFile := func(name, dest string, mode os.FileMode) error {
		for _, dir := range candidates {
			src := filepath.Join(dir, name)
			data, err := os.ReadFile(src)
			if err != nil {
				continue
			}
			return os.WriteFile(dest, data, mode)
		}
		return fmt.Errorf("missing %s (reinstall x-ui from vpn-outbound fork)", name)
	}
	if err := installFile("x-ui-socks@.service", filepath.Join(destDir, "x-ui-socks@.service"), 0o644); err != nil {
		return err
	}
	if err := installFile("x-ui-socks-start.sh", "/usr/local/bin/x-ui-socks-start.sh", 0o755); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

func vpnSocksStartScript() string {
	if _, err := os.Stat("/usr/local/bin/x-ui-socks-start.sh"); err == nil {
		return "/usr/local/bin/x-ui-socks-start.sh"
	}
	return ""
}
