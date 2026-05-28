import { useState } from 'react';
import { Checkbox, Form, Input, Modal, Upload, message } from 'antd';
import { InboxOutlined } from '@ant-design/icons';

import { importOpenvpn } from '@/api/vpnOutbound';

interface Props {
  open: boolean;
  inboundTags: string[];
  onClose: () => void;
  onDone: () => void;
}

export default function ImportOpenvpnModal({ open, inboundTags, onClose, onDone }: Props) {
  const [loading, setLoading] = useState(false);
  const [form] = Form.useForm();

  async function submit() {
    try {
      const v = await form.validateFields();
      setLoading(true);
      await importOpenvpn({
        tag: v.tag,
        config: v.config,
        username: v.username,
        password: v.password,
        addRouting: v.addRouting,
        inboundTags: v.addRouting ? inboundTags : undefined,
      });
      message.success('OpenVPN profile started (SOCKS outbound added)');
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
      title="Import OpenVPN (.ovpn)"
      open={open}
      onCancel={onClose}
      onOk={submit}
      confirmLoading={loading}
      width={720}
      destroyOnClose
    >
      <Form form={form} layout="vertical" initialValues={{ addRouting: false }}>
        <Form.Item name="tag" label="Profile tag" rules={[{ required: true, min: 2 }]}>
          <Input placeholder="iran-exit" />
        </Form.Item>
        <Form.Item label="Upload .ovpn">
          <Upload.Dragger
            accept=".ovpn"
            maxCount={1}
            beforeUpload={(file) => {
              file.text().then((text) => form.setFieldValue('config', text));
              return false;
            }}
          >
            <p className="ant-upload-drag-icon">
              <InboxOutlined />
            </p>
            <p className="ant-upload-text">Click or drop .ovpn file</p>
          </Upload.Dragger>
        </Form.Item>
        <Form.Item name="config" label="Config" rules={[{ required: true }]}>
          <Input.TextArea rows={8} />
        </Form.Item>
        <Form.Item name="username" label="Username">
          <Input />
        </Form.Item>
        <Form.Item name="password" label="Password">
          <Input.Password />
        </Form.Item>
        <Form.Item name="addRouting" valuePropName="checked">
          <Checkbox>Add routing rule for all inbounds → SOCKS outbound</Checkbox>
        </Form.Item>
      </Form>
    </Modal>
  );
}
