package controller

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v3/web/service"

	"github.com/gin-gonic/gin"
)

// VpnOutboundController handles VPN outbound profile import and lifecycle.
type VpnOutboundController struct {
	VpnProfileService service.VpnProfileService
}

// NewVpnOutboundController registers VPN outbound routes under /panel/xray/vpn-outbounds.
func NewVpnOutboundController(g *gin.RouterGroup) *VpnOutboundController {
	a := &VpnOutboundController{}
	a.initRouter(g)
	return a
}

func (a *VpnOutboundController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/vpn-outbounds")
	g.GET("/", a.list)
	g.POST("/import-wireguard", a.importWireguard)
	g.POST("/import-openvpn", a.importOpenVPN)
	g.POST("/:tag/enable", a.enable)
	g.POST("/:tag/disable", a.disable)
	g.POST("/:tag/test", a.test)
	g.POST("/:tag/delete", a.delete)
}

func (a *VpnOutboundController) list(c *gin.Context) {
	rows, err := a.VpnProfileService.ListProfiles()
	jsonObj(c, rows, err)
}

func (a *VpnOutboundController) importWireguard(c *gin.Context) {
	tag := c.PostForm("tag")
	conf := c.PostForm("config")
	addRouting := c.PostForm("addRouting") == "true" || c.PostForm("addRouting") == "1"
	inboundTags := parseInboundTags(c.PostForm("inboundTags"))
	view, err := a.VpnProfileService.ImportWireguard(tag, conf, addRouting, inboundTags)
	jsonObj(c, view, err)
}

func (a *VpnOutboundController) importOpenVPN(c *gin.Context) {
	tag := c.PostForm("tag")
	ovpn := c.PostForm("config")
	if ovpn == "" {
		ovpn = c.PostForm("ovpn")
	}
	req := service.ImportOpenVPNRequest{
		Tag:      tag,
		OvpnText: ovpn,
		Username: c.PostForm("username"),
		Password: c.PostForm("password"),
	}
	addRouting := c.PostForm("addRouting") == "true" || c.PostForm("addRouting") == "1"
	inboundTags := parseInboundTags(c.PostForm("inboundTags"))
	view, err := a.VpnProfileService.ImportOpenVPN(req, addRouting, inboundTags)
	jsonObj(c, view, err)
}

func (a *VpnOutboundController) enable(c *gin.Context) {
	tag := c.Param("tag")
	view, err := a.VpnProfileService.SetEnabled(tag, true)
	jsonObj(c, view, err)
}

func (a *VpnOutboundController) disable(c *gin.Context) {
	tag := c.Param("tag")
	view, err := a.VpnProfileService.SetEnabled(tag, false)
	jsonObj(c, view, err)
}

func (a *VpnOutboundController) delete(c *gin.Context) {
	tag := c.Param("tag")
	err := a.VpnProfileService.DeleteProfile(tag)
	jsonMsg(c, "deleted", err)
}

func (a *VpnOutboundController) test(c *gin.Context) {
	tag := c.Param("tag")
	ok, detail, err := a.VpnProfileService.TestProfile(tag)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, map[string]any{"success": ok, "detail": detail}, nil)
}

func parseInboundTags(raw string) []string {
	if raw == "" {
		return nil
	}
	var tags []string
	if err := json.Unmarshal([]byte(raw), &tags); err == nil {
		return tags
	}
	return nil
}
