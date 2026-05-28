import { useState } from 'react';
import { Checkbox, Form, Input, Modal, message } from 'antd';

import { importWireguard } from '@/api/vpnOutbound';

interface Props {
  open: boolean;
  inboundTags: string[];
  onClose: () => void;
  onDone: () => void;
}

export default function ImportWireguardModal({ open, inboundTags, onClose, onDone }: Props) {
  const [loading, setLoading] = useState(false);
  const [form] = Form.useForm();

  async function submit() {
    try {
      const v = await form.validateFields();
      setLoading(true);
      await importWireguard({
        tag: v.tag,
        config: v.config,
        addRouting: v.addRouting,
        inboundTags: v.addRouting ? inboundTags : undefined,
      });
      message.success('WireGuard outbound imported');
      form.resetFields();
      onDone();
      onClose();
    } catch (e) {
      message.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <Modal
      title="Import WireGuard (.conf)"
      open={open}
      onCancel={onClose}
      onOk={submit}
      confirmLoading={loading}
      width={720}
      destroyOnClose
    >
      <Form form={form} layout="vertical" initialValues={{ addRouting: false }}>
        <Form.Item name="tag" label="Profile tag" rules={[{ required: true, min: 2 }]}>
          <Input placeholder="my-wg-relay" />
        </Form.Item>
        <Form.Item
          name="config"
          label="wg-quick config"
          rules={[{ required: true }]}
          extra="Paste [Interface] and [Peer] blocks from your .conf file."
        >
          <Input.TextArea rows={12} placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.0.0.2/32&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = ..." />
        </Form.Item>
        <Form.Item name="addRouting" valuePropName="checked">
          <Checkbox>Add routing rule for all inbounds → this outbound</Checkbox>
        </Form.Item>
      </Form>
    </Modal>
  );
}
