'use client';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { useAction, useApi } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import { useToast } from '@/lib/toast';
import type { WazuhSettings, WazuhStatus, WazuhTestResult } from '@/lib/types';
import { Button, Card, Field, Notice, Switch, TextArea, TextInput } from './ui';

const DEFAULTS: WazuhSettings = { enabled: false, indexer_url: '', username: '', password: '', ca_pem: '', verify_tls: true, interval_minutes: 60 };

/** The form values as the API expects them (`password_set` is read-only). */
function body(w: WazuhSettings) {
  return { enabled: w.enabled, indexer_url: w.indexer_url, username: w.username, password: w.password, ca_pem: w.ca_pem, verify_tls: w.verify_tls, interval_minutes: Number(w.interval_minutes) };
}

/** Settings > Wazuh: read the vulnerabilities Wazuh found from its indexer. The password is never shown (`password_set`). */
export function WazuhCard({ saved, onSaved, canWrite }: { saved: WazuhSettings | undefined; onSaved: () => void; canWrite: boolean }) {
  const { t, ago } = useI18n();
  const toast = useToast();
  const act = useAction();
  const [w, setW] = useState<WazuhSettings>(saved ?? DEFAULTS);
  const [dirty, setDirty] = useState(false);
  const [test, setTest] = useState<WazuhTestResult | null>(null);
  const status = useApi<WazuhStatus>('/integrations/wazuh/status', { poll: 15000 });
  const [syncErr, setSyncErr] = useState<string | null>(null);

  useEffect(() => { if (saved && !dirty) setW(saved); }, [saved, dirty]);
  const set = (patch: Partial<WazuhSettings>) => { setW({ ...w, ...patch }); setDirty(true); setTest(null); };

  const save = () => act.run(async () => {
    await api('PUT', '/settings/integrations', { wazuh: body(w) });
    setDirty(false);
    toast.success(t('common.saved'));
    onSaved();
    status.reload();
  });
  // Tests the form as it stands (an empty password means the stored one).
  const runTest = () => act.run(async () => {
    setTest(await api<WazuhTestResult>('POST', '/integrations/wazuh/test', { wazuh: body(w) }));
  });
  const sync = () => act.run(async () => {
    const s = await api<WazuhStatus>('POST', '/integrations/wazuh/sync');
    setSyncErr(s.ok === false ? s.error : null);
    if (s.ok !== false) toast.success(t('settings.wazuh.synced'));
    status.reload();
  });

  const s = status.data;
  return (
    <Card title={t('settings.wazuh')} actions={canWrite ? <Button variant="primary" small disabled={act.pending || !dirty} onClick={() => void save()}>{t('common.save')}</Button> : null}>
      <div className="stack" style={{ gap: 14 }}>
        <p className="field__hint">{t('settings.wazuh.note')}</p>
        <Notice kind="info">{t('settings.wazuh.hint26')}</Notice>
        <Switch checked={w.enabled} disabled={!canWrite} onChange={(v) => set({ enabled: v })}>{t('settings.wazuh.enabled')}</Switch>
        <div className="form-grid">
          <div className="span-all"><Field label={t('settings.wazuh.url')}>{(i) => <TextInput id={i} value={w.indexer_url} placeholder="https://wazuh-indexer.example.com:9200" spellCheck={false} disabled={!canWrite} onChange={(e) => set({ indexer_url: e.target.value })} />}</Field></div>
          <Field label={t('settings.wazuh.user')}>{(i) => <TextInput id={i} value={w.username} autoComplete="off" disabled={!canWrite} onChange={(e) => set({ username: e.target.value })} />}</Field>
          <Field label={t('settings.wazuh.password')} hint={w.password_set ? t('settings.wazuh.password_set') : undefined}>{(i) => <TextInput id={i} type="password" autoComplete="new-password" value={w.password} disabled={!canWrite} onChange={(e) => set({ password: e.target.value })} />}</Field>
          <div className="span-all"><Field label={t('settings.wazuh.ca')} hint={t('settings.wazuh.ca_hint')}>{(i) => <TextArea id={i} className="input--code" rows={4} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={w.ca_pem} disabled={!canWrite} onChange={(e) => set({ ca_pem: e.target.value })} />}</Field></div>
          <Field label={t('settings.wazuh.interval')}>{(i) => <TextInput id={i} type="number" min={5} max={1440} value={w.interval_minutes} disabled={!canWrite} onChange={(e) => set({ interval_minutes: Number(e.target.value) })} />}</Field>
          <div className="stack" style={{ gap: 6, justifyContent: 'flex-end' }}>
            <Switch checked={w.verify_tls} disabled={!canWrite} onChange={(v) => set({ verify_tls: v })}>{t('settings.wazuh.verify')}</Switch>
          </div>
        </div>
        {!w.verify_tls && <Notice kind="error">{t('settings.wazuh.verify_warn')}</Notice>}
        {act.error && <Notice kind="error">{act.error}</Notice>}
        {canWrite && (
          <div className="row">
            <Button small disabled={act.pending || !w.indexer_url} onClick={() => void runTest()}>{t('settings.wazuh.test')}</Button>
            <Button small disabled={act.pending || dirty || !w.enabled} onClick={() => void sync()}>{t('settings.wazuh.sync')}</Button>
          </div>
        )}
        {canWrite && dirty && w.enabled && <p className="field__hint">{t('settings.wazuh.save_first')}</p>}
        {test && (test.ok ? <Notice kind="ok">{t('settings.wazuh.test.ok', { v: test.version ?? '', n: test.agents ?? 0 })}</Notice> : <Notice kind="error">{t('settings.wazuh.test.fail', { e: test.error ?? '' })}</Notice>)}
        {syncErr && <Notice kind="error">{t('settings.wazuh.sync_fail', { e: syncErr })}</Notice>}

        {s && (
          <div className="stack" style={{ gap: 8 }}>
            <p className="label">{t('settings.wazuh.status')}</p>
            {s.last_sync_at == null
              ? <p className="muted">{t('settings.wazuh.status.never')}</p>
              : s.ok
                ? <Notice kind="ok">{t('settings.wazuh.status.ok', { when: ago(s.last_sync_at) })}</Notice>
                : <Notice kind="error">{t('settings.wazuh.status.fail', { when: ago(s.last_sync_at), e: s.error })}</Notice>}
            {s.last_sync_at != null && <p className="muted">{t('settings.wazuh.counts', { n: s.findings, h: s.matched_hosts })}</p>}
            {s.unmatched_agents.length > 0 && (
              <div>
                <p className="label" style={{ marginBottom: 4 }}>{t('settings.wazuh.unmatched')}</p>
                <p className="field__hint">{t('settings.wazuh.unmatched.hint')}</p>
                <ul style={{ margin: 0, paddingLeft: 20, fontSize: 13 }}>
                  {s.unmatched_agents.map((a) => <li key={a.id}>{t('settings.wazuh.unmatched.row', { name: a.name || '?', id: a.id, n: a.findings })}</li>)}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}
