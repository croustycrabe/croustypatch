'use client';
import { Plus, Trash } from '@phosphor-icons/react';
import { useState } from 'react';
import { api } from '@/lib/api';
import { useAction } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import type { AiProfile, AiSettings } from '@/lib/types';
import { Button, Field, Notice, Select, Switch, Tag, TextInput } from './ui';

type TestResult = { ok: boolean; model?: string; latency_ms: number; contextual_risk?: string; error?: string };

const newId = () => (typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `p${Date.now()}${Math.floor(Math.random() * 1e6)}`);

/** Settings > AI: named OpenAI-compatible endpoints, each a cheap ("simple") or stronger ("complex") model, and which one serves what. */
export function AiProfiles({ ai, onChange, writable }: { ai: AiSettings; onChange: (a: AiSettings) => void; writable: boolean }) {
  const { t } = useI18n();
  const act = useAction();
  const [results, setResults] = useState<Record<string, TestResult>>({});
  const set = (id: string, patch: Partial<AiProfile>) => onChange({ ...ai, profiles: ai.profiles.map((p) => (p.id === id ? { ...p, ...patch } : p)) });
  const add = () => onChange({ ...ai, profiles: [...ai.profiles, { id: newId(), name: '', tier: 'simple', base_url: '', model: '', api_key: '', enabled: true, timeout_secs: 90 }] });
  const remove = (id: string) => onChange({ ...ai, profiles: ai.profiles.filter((p) => p.id !== id), use: Object.fromEntries(Object.entries(ai.use).filter(([, v]) => v !== id)) });
  const setUse = (k: 'context_validation' | 'docker_upgrade' | 'docker_advice', v: string) => {
    const use = { ...ai.use };
    if (v) use[k] = v; else delete use[k];
    onChange({ ...ai, use });
  };
  const test = (id: string) => act.run(async () => setResults({ ...results, [id]: await api<TestResult>('POST', '/ai/test', { profile: id }) }));

  return (
    <div className="stack" style={{ gap: 16 }}>
      <p className="field__hint">{t('settings.ai.note')}</p>
      {ai.profiles.length === 0 && <p className="muted">{t('settings.ai.none')}</p>}
      {ai.profiles.map((p) => {
        const r = results[p.id];
        return (
          <div key={p.id} className="stack" style={{ gap: 10, padding: 12, border: '1px solid var(--border, #8884)', borderRadius: 8 }}>
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <div className="row"><strong>{p.name || t('settings.ai.unnamed')}</strong><Tag>{t(`settings.ai.tier.${p.tier}` as 'settings.ai.tier.simple')}</Tag></div>
              <Switch checked={p.enabled} disabled={!writable} onChange={(v) => set(p.id, { enabled: v })}>{t('settings.ai.enabled')}</Switch>
            </div>
            <div className="form-grid">
              <Field label={t('settings.ai.name')}>{(i) => <TextInput id={i} value={p.name} maxLength={80} disabled={!writable} onChange={(e) => set(p.id, { name: e.target.value })} />}</Field>
              <Field label={t('settings.ai.tier')} hint={t('settings.ai.tier_hint')}>{(i) => (
                <Select id={i} value={p.tier} disabled={!writable} onChange={(e) => set(p.id, { tier: e.target.value as AiProfile['tier'] })}>
                  <option value="simple">{t('settings.ai.tier.simple')}</option>
                  <option value="complex">{t('settings.ai.tier.complex')}</option>
                </Select>)}</Field>
              <Field label={t('settings.ai.url')}>{(i) => <TextInput id={i} value={p.base_url} placeholder="http://localhost:11434/v1" disabled={!writable} onChange={(e) => set(p.id, { base_url: e.target.value })} />}</Field>
              <Field label={t('settings.ai.model')}>{(i) => <TextInput id={i} value={p.model} disabled={!writable} onChange={(e) => set(p.id, { model: e.target.value })} />}</Field>
              <Field label={t('settings.ai.key')} hint={p.api_key_set ? t('settings.ai.key_set') : undefined}>{(i) => <TextInput id={i} type="password" autoComplete="off" value={p.api_key} disabled={!writable} onChange={(e) => set(p.id, { api_key: e.target.value })} />}</Field>
              <Field label={t('settings.ai.timeout')}>{(i) => <TextInput id={i} type="number" min={5} max={600} value={p.timeout_secs ?? 90} disabled={!writable} onChange={(e) => set(p.id, { timeout_secs: Number(e.target.value) })} />}</Field>
            </div>
            {writable && (
              <div className="row">
                <Button small disabled={act.pending} onClick={() => void test(p.id)}>{act.pending ? <span className="cs-spinner" aria-hidden="true" /> : null}{t('ai.test')}</Button>
                <Button small onClick={() => remove(p.id)}><Trash size={14} aria-hidden="true" /> {t('settings.ai.delete')}</Button>
              </div>
            )}
            {r && (r.ok ? <Notice kind="ok">{t('ai.test.ok', { ms: r.latency_ms, risk: r.contextual_risk ?? '' })}</Notice> : <Notice kind="error">{t('ai.test.fail', { e: r.error ?? '' })}</Notice>)}
          </div>
        );
      })}
      {act.error && <Notice kind="error">{act.error}</Notice>}
      {writable && <div><Button small onClick={add}><Plus size={14} aria-hidden="true" /> {t('settings.ai.add')}</Button></div>}
      {ai.profiles.length > 0 && (
        <div className="form-grid">
          {(['context_validation', 'docker_upgrade', 'docker_advice'] as const).map((k) => (
            <Field key={k} label={t(`settings.ai.use.${k}` as 'settings.ai.use.context_validation')} hint={t(`settings.ai.use.${k}_hint` as 'settings.ai.use.context_validation_hint')}>{(i) => (
              <Select id={i} value={ai.use[k] ?? ''} disabled={!writable} onChange={(e) => setUse(k, e.target.value)}>
                <option value="">{t('settings.ai.use.auto')}</option>
                {ai.profiles.map((p) => <option key={p.id} value={p.id}>{p.name || p.id}</option>)}
              </Select>)}</Field>
          ))}
        </div>
      )}
    </div>
  );
}
