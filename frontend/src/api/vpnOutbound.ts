import { HttpUtil } from '@/utils';

export interface VpnProfileView {
  tag: string;
  type: 'wireguard' | 'openvpn';
  enabled: boolean;
  configPath?: string;
  socksPort?: number;
  tunName?: string;
  meta?: Record<string, unknown>;
  openvpnUp?: boolean;
  socksUp?: boolean;
  tunIp?: string;
}

export async function listVpnProfiles(): Promise<VpnProfileView[]> {
  const msg = await HttpUtil.get('/panel/xray/vpn-outbounds/');
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to list VPN profiles');
  return (msg.obj as VpnProfileView[]) || [];
}

export async function importWireguard(params: {
  tag: string;
  config: string;
  addRouting?: boolean;
  inboundTags?: string[];
}): Promise<VpnProfileView> {
  const body = new URLSearchParams();
  body.set('tag', params.tag);
  body.set('config', params.config);
  if (params.addRouting) body.set('addRouting', 'true');
  if (params.inboundTags?.length) body.set('inboundTags', JSON.stringify(params.inboundTags));
  const msg = await HttpUtil.post('/panel/xray/vpn-outbounds/import-wireguard', body);
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  return msg.obj as VpnProfileView;
}

export async function importOpenvpn(params: {
  tag: string;
  config: string;
  username?: string;
  password?: string;
  addRouting?: boolean;
  inboundTags?: string[];
}): Promise<VpnProfileView> {
  const body = new URLSearchParams();
  body.set('tag', params.tag);
  body.set('config', params.config);
  if (params.username) body.set('username', params.username);
  if (params.password) body.set('password', params.password);
  if (params.addRouting) body.set('addRouting', 'true');
  if (params.inboundTags?.length) body.set('inboundTags', JSON.stringify(params.inboundTags));
  const msg = await HttpUtil.post('/panel/xray/vpn-outbounds/import-openvpn', body);
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  return msg.obj as VpnProfileView;
}

export async function setVpnEnabled(tag: string, enabled: boolean): Promise<VpnProfileView> {
  const path = enabled
    ? `/panel/xray/vpn-outbounds/${encodeURIComponent(tag)}/enable`
    : `/panel/xray/vpn-outbounds/${encodeURIComponent(tag)}/disable`;
  const msg = await HttpUtil.post(path, undefined);
  if (!msg?.success) throw new Error(msg?.msg || 'Request failed');
  return msg.obj as VpnProfileView;
}

export async function deleteVpnProfile(tag: string): Promise<void> {
  const msg = await HttpUtil.post(`/panel/xray/vpn-outbounds/${encodeURIComponent(tag)}/delete`, undefined);
  if (!msg?.success) throw new Error(msg?.msg || 'Delete failed');
}

export async function testVpnProfile(tag: string): Promise<{ success: boolean; detail: string }> {
  const msg = await HttpUtil.post(`/panel/xray/vpn-outbounds/${encodeURIComponent(tag)}/test`, undefined);
  if (!msg?.success) throw new Error(msg?.msg || 'Test failed');
  return msg.obj as { success: boolean; detail: string };
}
