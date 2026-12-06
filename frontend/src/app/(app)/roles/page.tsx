'use client';
import { useMemo, useState } from 'react';
import { Button, Check, ConfirmDialog, Dialog, Empty, Field, Notice, PageHeader, Select, Spinner, Table, Tag, TextInput } from '@/components/ui';
import { allows, api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useAction, useApi } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import type { GroupAccess, HostGroup, PermissionCatalogue, Role, UserRow } from '@/lib/types';

// Column order of the matrix; actions the server defines beyond these come after, in catalogue order.
const ACTION_ORDER = ['read', 'create', 'write', 'delete'];
type Access = 'none' | 'read' | 'write';

interface Form {
  id?: string;
  name: string;
  description: string;
  builtin: boolean;
  global: boolean;
  perms: Set<string>; // explicit "resource:action"
  extra: string[]; // patterns the catalogue does not know: kept as they are
  allGroups: boolean;
  access: Record<string, Access>;
  groupsKnown: boolean; // the role came with group fields (or is new)
}

function fromRole(r: Role | null, cat: PermissionCatalogue, copy?: string): Form {
  const perms = new Set<string>();
  const list = r?.permissions ?? ['hosts:read'];
  const global = list.includes('*');
  for (const { resource, actions } of cat.resources) for (const a of actions) if (allows(list, `${resource}:${a}`)) perms.add(`${resource}:${a}`);
  const known = (p: string) => cat.resources.some(({ resource, actions }) => actions.some((a) => allows([p], `${resource}:${a}`)));
  const access: Record<string, Access> = {};
  for (const g of r?.group_access ?? []) access[g.group_id] = g.access;
  return {
    id: copy ? undefined : r?.id,
    name: r ? (copy ? `${r.name} ${copy}` : r.name) : '',
    description: r?.description ?? '',
    builtin: copy ? false : (r?.builtin ?? false),
    global,
    perms,
    extra: list.filter((p) => p !== '*' && !known(p)),
    allGroups: r?.all_groups ?? true,
    access,
    groupsKnown: r === null || r.all_groups !== undefined,
  };
}

function toPermissions(f: Form, cat: PermissionCatalogue, mine: string[]): string[] {
  if (f.global && allows(mine, '*')) return ['*'];
  const out: string[] = [];
  for (const { resource, actions } of cat.resources) {
    const on = actions.filter((a) => f.perms.has(`${resource}:${a}`));
    // `resource:*` only when you may grant it yourself (the server refuses to hand out more than you hold).
    if (on.length === actions.length && actions.length > 1 && allows(mine, `${resource}:*`)) out.push(`${resource}:*`);
    else out.push(...on.map((a) => `${resource}:${a}`));
  }
  return [...out, ...f.extra];
}

function PermissionMatrix({ cat, form, setForm, readOnly, mine }: { cat: PermissionCatalogue; form: Form; setForm: (f: Form) => void; readOnly: boolean; mine: string[] }) {
  const { t, tr } = useI18n();
  const columns = useMemo(() => {
    const all = [...new Set(cat.resources.flatMap((r) => r.actions))];
    return [...ACTION_ORDER.filter((a) => all.includes(a)), ...all.filter((a) => !ACTION_ORDER.includes(a))];
  }, [cat]);
  const locked = readOnly;
  const can = (k: string) => allows(mine, k);
  const set = (keys: string[], on: boolean) => {
    const n = new Set(form.perms);
    for (const k of keys) { if (on) n.add(k); else n.delete(k); }
    setForm({ ...form, perms: n });
  };
  return (
    <div className="stack" role="group" aria-label={t('roles.permissions')}>
      <Check checked={form.global} disabled={locked || !can('*')} onChange={(v) => setForm({ ...form, global: v })}>
        <strong>{t('roles.global')}</strong> <span className="sub">{t('roles.global.hint')}</span>
      </Check>
      <div className="tbl-wrap">
        <table className="tbl" data-testid="perm-matrix">
          <thead>
            <tr>
              <th>{t('roles.module')}</th>
              {columns.map((a) => <th key={a}>{tr('perm', a)}</th>)}
              <th>{t('roles.all')}</th>
            </tr>
          </thead>
          <tbody>
            {cat.resources.map(({ resource, actions }) => {
              const keys = actions.map((a) => `${resource}:${a}`);
              const allOn = form.global || keys.every((k) => form.perms.has(k));
              return (
                <tr key={resource}>
                  <td className="strong">{tr('res', resource)} <span className="sub">{resource}</span></td>
                  {columns.map((a) => {
                    if (!actions.includes(a)) return <td key={a} />;
                    const k = `${resource}:${a}`;
                    return (
                      <td key={a}>
                        <input type="checkbox" aria-label={k} checked={form.global || form.perms.has(k)} disabled={locked || form.global || !can(k)} onChange={(e) => set([k], e.target.checked)} style={{ accentColor: 'var(--primary)', width: 18, height: 18 }} />
                      </td>
                    );
                  })}
                  <td>
                    <input type="checkbox" aria-label={`${resource}:*`} checked={allOn} disabled={locked || form.global || keys.some((k) => !can(k))} onChange={(e) => set(keys, e.target.checked)} style={{ accentColor: 'var(--primary)', width: 18, height: 18 }} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {form.extra.length > 0 && (
        <div className="stack">
          <span className="sub">{t('roles.extra')}</span>
          <div className="pkgs">{form.extra.map((p) => <Tag key={p}>{p}</Tag>)}</div>
        </div>
      )}
    </div>
  );
}

function GroupScope({ form, setForm, groups, readOnly }: { form: Form; setForm: (f: Form) => void; groups: HostGroup[] | undefined; readOnly: boolean }) {
  const { t } = useI18n();
  return (
    <div className="stack" data-testid="group-scope">
      <h3>{t('roles.scope')}</h3>
      <Check checked={form.allGroups} disabled={readOnly} onChange={(v) => setForm({ ...form, allGroups: v })}>{t('roles.all_groups')}</Check>
      <p className="sub">{t('roles.scope.hint')}</p>
      {!form.allGroups && (!groups ? <Notice>{t('roles.scope.nogroups')}</Notice> : groups.length === 0 ? <Empty>{t('common.empty')}</Empty> : (
        <Table head={[t('common.name'), t('roles.access')]}>
          {groups.map((g) => (
            <tr key={g.id}>
              <td>{g.name}</td>
              <td>
                <Select aria-label={g.name} value={form.access[g.id] ?? 'none'} disabled={readOnly} onChange={(e) => setForm({ ...form, access: { ...form.access, [g.id]: e.target.value as Access } })}>
                  <option value="none">{t('roles.access.none')}</option>
                  <option value="read">{t('roles.access.read')}</option>
                  <option value="write">{t('roles.access.write')}</option>
                </Select>
              </td>
            </tr>
          ))}
        </Table>
      ))}
    </div>
  );
}

function Roles() {
  const { t } = useI18n();
  const { can, me } = useAuth();
  const mine = me?.permissions ?? [];
  const roles = useApi<Role[]>(can('roles:read') ? '/roles' : null);
  const cat = useApi<PermissionCatalogue>(can('roles:read') ? '/roles/permissions' : null);
  const users = useApi<UserRow[]>(can('users:read') ? '/users' : null);
  const groups = useApi<HostGroup[]>(can('groups:read') ? '/groups' : null);
  const act = useAction();
  const [form, setForm] = useState<Form | null>(null);
  const [del, setDel] = useState<Role | null>(null);
  const [confirmEmpty, setConfirmEmpty] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);

  const countOf = (id: string) => (users.data ? users.data.filter((u) => u.role_id === id).length : undefined);
  const open = (r: Role | null, copy?: boolean) => { act.clearError(); setRefusal(null); setForm(fromRole(r, cat.data!, copy ? t('roles.copy_suffix') : undefined)); };
  const readOnly = !form || form.builtin || !can(form.id ? 'roles:write' : 'roles:create');

  const doSave = () => act.run(async () => {
    const f = form!;
    const group_access: GroupAccess[] = Object.entries(f.access).filter(([, a]) => a !== 'none').map(([group_id, access]) => ({ group_id, access: access as 'read' | 'write' }));
    const body: Record<string, unknown> = { name: f.name, description: f.description, permissions: toPermissions(f, cat.data!, mine) };
    if (f.groupsKnown) { body.all_groups = f.allGroups; body.group_access = f.allGroups ? [] : group_access; }
    if (f.id) await api('PUT', `/roles/${f.id}`, body);
    else await api('POST', '/roles', body);
    setForm(null);
    roles.reload();
  });
  const save = () => {
    if (toPermissions(form!, cat.data!, mine).length === 0) setConfirmEmpty(true);
    else void doSave();
  };
  const askDelete = (r: Role) => {
    const n = countOf(r.id);
    if (n) setRefusal(t('roles.delete_refused', { name: r.name, n }));
    else { setRefusal(null); setDel(r); }
  };

  const scopeLabel = (r: Role) => (r.all_groups === undefined ? '—' : r.all_groups ? t('roles.all_groups') : t('roles.n_groups', { n: r.group_access?.length ?? 0 }));
  const loaded = roles.data && cat.data;

  return (
    <>
      <PageHeader title={t('roles.title')} subtitle={t('roles.subtitle')}
        actions={can('roles:create') && cat.data && <Button variant="primary" onClick={() => open(null)}>{t('roles.new')}</Button>} />
      {!can('roles:read') && <Notice kind="error">{t('roles.no_access')}</Notice>}
      {refusal && <Notice kind="error">{refusal}</Notice>}
      {act.error && !form && <Notice kind="error">{act.error}</Notice>}

      {can('roles:read') && (!loaded ? (roles.error || cat.error ? <Notice kind="error">{(roles.error ?? cat.error)!.message}</Notice> : <Spinner />) : (
        <Table head={[t('common.name'), t('common.description'), t('roles.permissions'), t('roles.scope'), t('roles.users'), t('common.actions')]}>
          {roles.data!.map((r) => (
            <tr key={r.id} data-role={r.name}>
              <td>{r.name}{r.builtin && <> <Tag>{t('roles.builtin')}</Tag></>}</td>
              <td className="wrap">{r.description || '—'}</td>
              <td className="wrap"><div className="pkgs">{r.permissions.slice(0, 6).map((p) => <Tag key={p}>{p}</Tag>)}{r.permissions.length > 6 && <Tag>+{r.permissions.length - 6}</Tag>}</div></td>
              <td>{scopeLabel(r)}</td>
              <td data-testid="role-users">{countOf(r.id) ?? '—'}</td>
              <td><div className="row row--tight">
                <Button small onClick={() => open(r)}>{r.builtin || !can('roles:write') ? t('common.details') : t('common.edit')}</Button>
                {can('roles:create') && <Button small onClick={() => open(r, true)}>{t('roles.duplicate')}</Button>}
                {!r.builtin && can('roles:delete') && <Button small onClick={() => askDelete(r)}>{t('common.delete')}</Button>}
              </div></td>
            </tr>
          ))}
        </Table>
      ))}

      <Dialog open={!!form} wide title={form?.name || t('roles.new')} onClose={() => setForm(null)}>
        {form && cat.data && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); save(); }}>
            {form.builtin && <Notice>{t('roles.readonly')}</Notice>}
            <div className="form-grid">
              <Field label={t('common.name')}>{(i) => <TextInput id={i} value={form.name} disabled={readOnly} onChange={(e) => setForm({ ...form, name: e.target.value })} required />}</Field>
              <Field label={t('common.description')}>{(i) => <TextInput id={i} value={form.description} disabled={readOnly} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
            </div>
            <PermissionMatrix cat={cat.data} form={form} setForm={setForm} readOnly={readOnly} mine={mine} />
            {form.groupsKnown && <GroupScope form={form} setForm={setForm} groups={groups.data} readOnly={readOnly} />}
            {act.error && <Notice kind="error">{act.error}</Notice>}
            <div className="row">{!readOnly && <Button variant="primary" type="submit" disabled={act.pending}>{t('common.save')}</Button>}<Button onClick={() => setForm(null)}>{t('common.close')}</Button></div>
          </form>
        )}
      </Dialog>

      <ConfirmDialog danger message={confirmEmpty ? t('roles.confirm_empty') : null} onNo={() => setConfirmEmpty(false)} onYes={() => { setConfirmEmpty(false); void doSave(); }} />
      <ConfirmDialog danger message={del ? t('roles.confirm_delete') : null} onNo={() => setDel(null)} onYes={() => { const r = del!; setDel(null); void act.run(async () => { await api('DELETE', `/roles/${r.id}`); roles.reload(); }); }} />
    </>
  );
}

export default function Page() {
  return <><Roles /></>;
}
