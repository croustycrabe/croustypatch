'use client';
import { useState } from 'react';
import { Button, ConfirmDialog, Dialog, Empty, Field, Notice, PageHeader, Select, Spinner, Switch, Table, Tag, TextInput } from '@/components/ui';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useAction, useApi } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import type { Role, Settings as SettingsT, UserRow } from '@/lib/types';

function Users() {
  const { t, date } = useI18n();
  const { can, me } = useAuth();
  const users = useApi<UserRow[]>(can('users:read') ? '/users' : null);
  const roles = useApi<Role[]>(can('roles:read') ? '/roles' : null);
  const act = useAction();

  const [uForm, setUForm] = useState<{ id?: string; username: string; display_name: string; email: string; password: string; role_id: string } | null>(null);
  const [reset, setReset] = useState<{ id: string; username: string; password: string } | null>(null);
  const [delUser, setDelUser] = useState<UserRow | null>(null);
  const [reset2fa, setReset2fa] = useState<UserRow | null>(null);
  const sec = useApi<SettingsT>(can('settings:read') ? '/settings' : null);

  const roleName = (id: string) => roles.data?.find((r) => r.id === id)?.name ?? '—';
  const saveUser = () => act.run(async () => {
    const f = uForm!;
    if (f.id) await api('PATCH', `/users/${f.id}`, { display_name: f.display_name, email: f.email || null, role_id: f.role_id });
    else await api('POST', '/users', { username: f.username, display_name: f.display_name, email: f.email || null, password: f.password, role_id: f.role_id });
    setUForm(null);
    users.reload();
  });
  return (
    <>
      <PageHeader title={t('users.title')} subtitle={t('users.subtitle')}
        actions={can('users:create') && <Button variant="primary" onClick={() => { act.clearError(); setUForm({ username: '', display_name: '', email: '', password: '', role_id: roles.data?.find((r) => r.name === 'operator')?.id ?? '' }); }}>{t('users.new')}</Button>} />
      {act.error && !uForm && !reset && <Notice kind="error">{act.error}</Notice>}

      {(!users.data ? (users.error ? <Notice kind="error">{users.error.message}</Notice> : <Spinner />) : (
        <>
        {can('settings:read') && sec.data && (
          <div style={{ marginBottom: 16 }}>
            <Switch checked={sec.data.security.require_2fa} disabled={!can('settings:write') || act.pending} onChange={(v) => void act.run(async () => { await api('PUT', '/settings/security', { require_2fa: v }); sec.reload(); })}>{t('users.2fa.require')}</Switch>
            <p className="field__hint">{t('users.2fa.require.hint')}</p>
          </div>
        )}
        <Table head={[t('users.username'), t('users.role'), t('users.2fa'), t('users.last_login'), t('common.status'), t('common.actions')]} empty={users.data.length === 0 && <Empty>{t('common.empty')}</Empty>}>
          {users.data.map((u) => (
            <tr key={u.id}>
              <td>{u.username}{u.is_fallback_admin && <> <Tag>{t('users.fallback')}</Tag></>}<span className="sub">{u.display_name || u.email || u.auth_source}</span></td>
              <td>{roleName(u.role_id)}</td>
              <td>{u.auth_source !== 'local' ? <Tag>{t('users.2fa.sso')}</Tag> : u.two_factor ? <Tag tone="ok">{t('users.2fa.on')}</Tag> : '—'}</td>
              <td className="nowrap">{u.last_login_at ? date(u.last_login_at) : t('common.never')}</td>
              <td>{u.disabled ? <Tag>{t('users.disabled')}</Tag> : '—'}</td>
              <td><div className="row row--tight">
                {can('users:write') && <Button small onClick={() => { act.clearError(); setUForm({ id: u.id, username: u.username, display_name: u.display_name, email: u.email ?? '', password: '', role_id: u.role_id }); }}>{t('common.edit')}</Button>}
                {can('users:write') && u.id !== me?.id && <Button small onClick={() => void act.run(async () => { await api('PATCH', `/users/${u.id}`, { disabled: !u.disabled }); users.reload(); })}>{u.disabled ? t('users.enable') : t('users.disable')}</Button>}
                {can('users:write') && u.auth_source === 'local' && u.two_factor && <Button small onClick={() => setReset2fa(u)}>{t('users.2fa.reset')}</Button>}
                {can('users:write') && u.auth_source === 'local' && <Button small onClick={() => { act.clearError(); setReset({ id: u.id, username: u.username, password: '' }); }}>{t('users.reset')}</Button>}
                {can('users:delete') && u.id !== me?.id && <Button small onClick={() => setDelUser(u)}>{t('common.delete')}</Button>}
              </div></td>
            </tr>
          ))}
        </Table>
        </>
      ))}

      <Dialog open={!!uForm} title={uForm?.id ? t('common.edit') : t('users.new')} onClose={() => setUForm(null)}>
        {uForm && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); void saveUser(); }}>
            <Field label={t('users.username')}>{(i) => <TextInput id={i} value={uForm.username} disabled={!!uForm.id} onChange={(e) => setUForm({ ...uForm, username: e.target.value })} required autoFocus />}</Field>
            <Field label={t('users.display')}>{(i) => <TextInput id={i} value={uForm.display_name} onChange={(e) => setUForm({ ...uForm, display_name: e.target.value })} />}</Field>
            <Field label={t('users.email')}>{(i) => <TextInput id={i} type="email" value={uForm.email} onChange={(e) => setUForm({ ...uForm, email: e.target.value })} />}</Field>
            {!uForm.id && <Field label={t('users.password')} hint={t('users.password.hint')}>{(i) => <TextInput id={i} type="password" autoComplete="new-password" minLength={12} value={uForm.password} onChange={(e) => setUForm({ ...uForm, password: e.target.value })} required />}</Field>}
            <Field label={t('users.role')}>{(i) => <Select id={i} value={uForm.role_id} onChange={(e) => setUForm({ ...uForm, role_id: e.target.value })} required><option value="" />{roles.data?.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</Select>}</Field>
            {act.error && <Notice kind="error">{act.error}</Notice>}
            <div className="row"><Button variant="primary" type="submit" disabled={act.pending}>{t('common.save')}</Button><Button onClick={() => setUForm(null)}>{t('common.cancel')}</Button></div>
          </form>
        )}
      </Dialog>

      <Dialog open={!!reset} title={t('users.reset')} onClose={() => setReset(null)}>
        {reset && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); void act.run(async () => { await api('PATCH', `/users/${reset.id}`, { password: reset.password }); setReset(null); }); }}>
            <p>{reset.username}</p>
            <Field label={t('users.password')} hint={t('users.password.hint')}>{(i) => <TextInput id={i} type="password" autoComplete="new-password" minLength={12} value={reset.password} onChange={(e) => setReset({ ...reset, password: e.target.value })} required autoFocus />}</Field>
            {act.error && <Notice kind="error">{act.error}</Notice>}
            <div className="row"><Button variant="primary" type="submit" disabled={act.pending}>{t('common.save')}</Button><Button onClick={() => setReset(null)}>{t('common.cancel')}</Button></div>
          </form>
        )}
      </Dialog>

      <ConfirmDialog danger message={reset2fa ? t('users.2fa.confirm_reset') : null} onNo={() => setReset2fa(null)} onYes={() => { const u = reset2fa!; setReset2fa(null); void act.run(async () => { await api('DELETE', `/users/${u.id}/2fa`); users.reload(); }); }} />
      <ConfirmDialog danger message={delUser ? t('users.confirm_delete') : null} onNo={() => setDelUser(null)} onYes={() => { const u = delUser!; setDelUser(null); void act.run(async () => { await api('DELETE', `/users/${u.id}`); users.reload(); }); }} />
    </>
  );
}

export default function Page() {
  return <><Users /></>;
}
