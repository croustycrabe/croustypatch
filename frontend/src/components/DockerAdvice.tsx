'use client';
import { Copy, PushPin, Robot } from '@phosphor-icons/react';
import { useState } from 'react';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useAction, useApi } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import { useToast } from '@/lib/toast';
import type { AdviceAiReview, AdviceCount, AdviceSeverity, DockerAdviceData } from '@/lib/types';
import { Button, Dialog, Notice, Spinner, Tag } from './ui';

export interface AdviceTarget { host_id: string; hostname: string; name: string; package: string }

const ORDER: AdviceSeverity[] = ['high', 'medium', 'low', 'info'];
const TONE = { high: 'danger', medium: 'warn', low: 'info', info: 'neutral' } as const;
const PRE = { margin: 0, padding: 8, overflow: 'auto', whiteSpace: 'pre', border: '1px solid currentColor', borderRadius: 6 } as const;

/** The most severe level present in an advisor count, with the total; null when there is nothing (or the server is older). */
export function adviceSummary(c?: AdviceCount | null): { top: AdviceSeverity; n: number } | null {
  if (!c) return null;
  const n = ORDER.reduce((a, k) => a + (c[k] ?? 0), 0);
  const top = ORDER.find((k) => (c[k] ?? 0) > 0);
  return top && n > 0 ? { top, n } : null;
}

/** Badge opening the findings of one container. Severity is written out and carries an icon, never colour alone. */
export function AdviceBadge({ count, name, onOpen }: { count?: AdviceCount | null; name: string; onOpen: () => void }) {
  const { t } = useI18n();
  const s = adviceSummary(count);
  if (!s) return null;
  const label = t('docker.advice.badge', { n: s.n, sev: t(`docker.advice.sev.${s.top}` as 'docker.advice.sev.high') });
  return (
    <span style={{ display: 'block', marginTop: 4 }}>
      <button type="button" className="btn btn--ghost btn--sm" style={{ padding: 0 }} onClick={onOpen} aria-label={`${t('docker.advice.open', { name })} (${label})`}>
        <Tag tone={TONE[s.top]}>{label}</Tag>
      </button>
    </span>
  );
}

/** Findings of a container: what the advisor saw, snippets to copy, the one safe fix (pin a floating tag) and an optional AI review. Advisory: nothing else is ever changed. */
export function DockerAdvice({ target, onClose, onChanged }: { target: AdviceTarget | null; onClose: () => void; onChanged: () => void }) {
  const { t, date } = useI18n();
  const { can } = useAuth();
  const toast = useToast();
  const act = useAction();
  const aiAct = useAction();
  const [fresh, setFresh] = useState<{ key: string; review: AdviceAiReview } | null>(null);
  const url = target ? `/docker/${target.host_id}/${encodeURIComponent(target.name)}/advice` : null;
  const res = useApi<DockerAdviceData>(url);
  const d = res.data;
  const canWrite = can('hosts:write') && can('tasks:create');
  const mine = fresh && target && fresh.key === `${target.host_id}|${target.name}` ? fresh.review : null;
  const review = mine ?? d?.ai_review ?? null;

  const copy = (text: string) => navigator.clipboard?.writeText(text).then(() => toast.success(t('common.copied')), () => toast.error(t('common.error')));
  const pin = () => target && act.run(async () => {
    await api('POST', '/tasks', { host_ids: [target.host_id], scope: 'docker', packages: [target.package], pin: true });
    toast.success(t('docker.advice.pin.queued', { name: target.name }));
    onChanged();
    onClose();
  });
  const ask = () => target && aiAct.run(async () => {
    const r = await api<AdviceAiReview>('POST', `${url}/ai`);
    setFresh({ key: `${target.host_id}|${target.name}`, review: r });
  });

  return (
    <Dialog open={!!target} title={target ? t('docker.advice.title', { name: target.name }) : ''} onClose={onClose} wide>
      {target && (
        <div className="stack">
          <p className="muted" style={{ margin: 0 }}>{target.hostname} · {t('docker.advice.note')}</p>
          {res.error ? <Notice kind="error">{t('docker.advice.loading_error')} {res.error.message}</Notice> : !d ? <Spinner /> : (
            <>
              {act.error && <Notice kind="error">{act.error}</Notice>}
              {(d.findings ?? []).length === 0 && <Notice kind="ok">{t('docker.advice.none')}</Notice>}
              <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
                {(d.findings ?? []).map((f) => (
                  <li key={f.id} className="stack" style={{ gap: 6 }}>
                    <div className="row row--tight"><Tag tone={TONE[f.severity] ?? 'neutral'}>{t(`docker.advice.sev.${f.severity}` as 'docker.advice.sev.high')}</Tag><b>{f.title}</b></div>
                    <p style={{ margin: 0 }}>{f.detail}</p>
                    {f.fix?.kind === 'pin_tag' && canWrite && (
                      <div>
                        <Button small variant="primary" icon={<PushPin size={14} weight="bold" />} disabled={act.pending} onClick={() => void pin()}>{t('docker.advice.pin', { tag: f.fix.tag })}</Button>
                        <span className="sub" style={{ display: 'block' }}>{t('docker.advice.pin.hint', { tag: f.fix.tag })}</span>
                      </div>
                    )}
                    {f.fix?.kind === 'snippet' && (
                      <div className="stack" style={{ gap: 4 }}>
                        <span className="sub">{t('docker.advice.snippet')}</span>
                        <pre className="mono" style={PRE} tabIndex={0}>{f.fix.yaml}</pre>
                        <div><Button small icon={<Copy size={14} weight="bold" />} onClick={() => void copy((f.fix as { yaml: string }).yaml)}>{t('docker.advice.copy')}</Button></div>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
              {d.ai?.available && (
                <section className="stack" aria-label={t('docker.advice.ai.title')}>
                  <h3 style={{ margin: 0 }}>{t('docker.advice.ai.title')}</h3>
                  <Notice kind="info">{t('docker.advice.ai.note')}</Notice>
                  {aiAct.error && <Notice kind="error">{aiAct.error}</Notice>}
                  {review && (
                    <div className="stack" style={{ gap: 6 }}>
                      <span className="sub">{t('docker.advice.ai.meta', { model: review.model ?? '', at: date(review.at, { dateStyle: 'medium', timeStyle: 'short' }) })}</span>
                      <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{review.text}</p>
                      {(review.suggestions ?? []).map((s, i) => (
                        <div key={i} className="stack" style={{ gap: 4 }}>
                          <b>{s.title}</b>
                          {s.detail && <span>{s.detail}</span>}
                          {s.yaml && (
                            <>
                              <pre className="mono" style={PRE} tabIndex={0}>{s.yaml}</pre>
                              <div><Button small icon={<Copy size={14} weight="bold" />} onClick={() => void copy(s.yaml!)}>{t('docker.advice.copy')}</Button></div>
                            </>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {canWrite && <div><Button small icon={<Robot size={14} weight="bold" />} disabled={aiAct.pending} onClick={() => void ask()}>{t(review ? 'docker.advice.ai.again' : 'docker.advice.ai')}</Button></div>}
                </section>
              )}
            </>
          )}
          <div className="row"><Button onClick={onClose}>{t('common.close')}</Button></div>
        </div>
      )}
    </Dialog>
  );
}
