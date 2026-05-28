import { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Popconfirm,
  Space,
  Table,
  Tag,
  Tooltip,
  message,
} from 'antd';
import {
  CloudUploadOutlined,
  DeleteOutlined,
  PlayCircleOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';

import {
  deleteVpnProfile,
  listVpnProfiles,
  setVpnEnabled,
  testVpnProfile,
  type VpnProfileView,
} from '@/api/vpnOutbound';
import ImportWireguardModal from './ImportWireguardModal';
import ImportOpenvpnModal from './ImportOpenvpnModal';

interface Props {
  inboundTags: string[];
  onRefreshXray: () => void;
}

export default function VpnOutboundPanel({ inboundTags, onRefreshXray }: Props) {
  const [rows, setRows] = useState<VpnProfileView[]>([]);
  const [loading, setLoading] = useState(false);
  const [wgOpen, setWgOpen] = useState(false);
  const [ovpnOpen, setOvpnOpen] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setRows(await listVpnProfiles());
    } catch (e) {
      message.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const columns: ColumnsType<VpnProfileView> = [
    { title: 'Tag', dataIndex: 'tag', key: 'tag' },
    {
      title: 'Type',
      dataIndex: 'type',
      render: (t: string) => <Tag color={t === 'openvpn' ? 'orange' : 'blue'}>{t}</Tag>,
    },
    {
      title: 'Status',
      key: 'status',
      render: (_, r) => (
        <Space size="small" wrap>
          <Tag color={r.enabled ? 'green' : 'default'}>{r.enabled ? 'enabled' : 'disabled'}</Tag>
          {r.type === 'openvpn' && (
            <>
              <Tag color={r.openvpnUp ? 'green' : 'red'}>ovpn</Tag>
              <Tag color={r.socksUp ? 'green' : 'red'}>socks:{r.socksPort}</Tag>
              {r.tunIp && <Tag>{r.tunIp}</Tag>}
            </>
          )}
        </Space>
      ),
    },
    {
      title: 'Meta',
      key: 'meta',
      render: (_, r) => {
        const ep = r.meta?.endpoint || r.meta?.remote;
        return ep ? String(ep) : '—';
      },
    },
    {
      title: 'Actions',
      key: 'actions',
      render: (_, r) => (
        <Space size="small" wrap>
          <Tooltip title="Test egress">
            <Button
              size="small"
              icon={<PlayCircleOutlined />}
              onClick={async () => {
                try {
                  const res = await testVpnProfile(r.tag);
                  message.info(res.success ? `OK: ${res.detail}` : `Failed: ${res.detail}`);
                } catch (e) {
                  message.error((e as Error).message);
                }
              }}
            />
          </Tooltip>
          <Button
            size="small"
            onClick={async () => {
              try {
                await setVpnEnabled(r.tag, !r.enabled);
                await refresh();
                onRefreshXray();
              } catch (e) {
                message.error((e as Error).message);
              }
            }}
          >
            {r.enabled ? 'Disable' : 'Enable'}
          </Button>
          <Popconfirm
            title={`Delete ${r.tag}?`}
            onConfirm={async () => {
              try {
                await deleteVpnProfile(r.tag);
                await refresh();
                onRefreshXray();
              } catch (e) {
                message.error((e as Error).message);
              }
            }}
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <Card
      size="small"
      title={
        <Space>
          <SafetyCertificateOutlined />
          VPN outbounds (WireGuard / OpenVPN)
        </Space>
      }
      extra={
        <Space>
          <Button icon={<CloudUploadOutlined />} onClick={() => setWgOpen(true)}>
            Import WG
          </Button>
          <Button type="primary" icon={<CloudUploadOutlined />} onClick={() => setOvpnOpen(true)}>
            Import OVPN
          </Button>
          <Button onClick={refresh}>Refresh</Button>
        </Space>
      }
      style={{ marginBottom: 16 }}
    >
      <Table
        size="small"
        rowKey="tag"
        loading={loading}
        dataSource={rows}
        columns={columns}
        pagination={false}
        locale={{ emptyText: 'No VPN profiles — import WireGuard .conf or OpenVPN .ovpn' }}
      />
      <ImportWireguardModal
        open={wgOpen}
        inboundTags={inboundTags}
        onClose={() => setWgOpen(false)}
        onDone={() => {
          refresh();
          onRefreshXray();
        }}
      />
      <ImportOpenvpnModal
        open={ovpnOpen}
        inboundTags={inboundTags}
        onClose={() => setOvpnOpen(false)}
        onDone={() => {
          refresh();
          onRefreshXray();
        }}
      />
    </Card>
  );
}
