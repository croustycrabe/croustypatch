'use client';
import { Copy } from '@phosphor-icons/react';
import { useMemo, useState } from 'react';
import { Button, Card, Field, Notice, Spinner, Tag, TextInput } from '@/components/ui';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useAction, useApi } from '@/lib/hooks';
import { useI18n } from '@/lib/i18n';
import { qrMatrix, qrPath } from '@/lib/qr';
import { useToast } from '@/lib/toast';
import type { TwoFactorSetup, TwoFactorStatus } from '@/lib/types';

/** The otpauth:// URI as an inline SVG QR code, drawn in the browser (the secret never goes to a third party). */
export function QrCode({ text, size = 200 }: { text: string; size?: number }) {
  const { d, n } = useMemo(() => {
    const p = qrPath(qrMatrix(text));
    return { d: p.d, n: p.size };
  }, [text]);
  return (
    <svg role="img" aria-label="QR code" width={size} height={size} viewBox={`0 0 ${n} ${n}`} shapeRendering="crispEdges" style={{ background: '#fff', borderRadius: 8, display: 'block' }}>
      <path d={d} fill="#000" />
    </svg>
  );
}

/** Account page card: status, enable (enrolment flow) and disable (password + code). */
export function TwoFactorCard() {
  const { t } = useI18n();
  const status = useApi<TwoFactorStatus>('/auth/2fa');
  const { refresh } = useAuth();
  const act = useAction();
  const [mode, setMode] = useState<'idle' | 'enroll' | 'disable'>('idle');
  const [pw, setPw] = useState('');
  const [code, setCode] = useState('');
  const s = status.data;
  const done = () => { setMode('idle'); status.reload(); void refresh(); };
  return (
    <Card title={t('twofa.title')}>
      {!s ? (status.error ? <Notice kind="error">{status.error.message}</Notice> : <Spinner />) : !s.available ? (
        <p className="muted">{t('twofa.unavailable')}</p>
      ) : (
        <div className="stack">
          <p className="muted">{t('twofa.intro')}</p>
          <div className="row">
            <Tag tone={s.enabled ? 'ok' : undefined}>{s.enabled ? t('twofa.on') : t('twofa.off')}</Tag>
            {s.enabled && <span className="muted">{t('twofa.recovery_left', { n: s.recovery_remaining })}</span>}
          </div>
          {mode === 'idle' && !s.enabled && <div><Button variant="primary" onClick={() => setMode('enroll')}>{t('twofa.enable')}</Button></div>}
          {mode === 'idle' && s.enabled && <div><Button onClick={() => { act.clearError(); setPw(''); setCode(''); setMode('disable'); }}>{t('twofa.disable')}</Button></div>}
          {mode === 'enroll' && <TwoFactorEnroll onDone={done} onCancel={() => { setMode('idle'); status.reload(); }} />}
          {mode === 'disable' && (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); void act.run(async () => { await api('POST', '/auth/2fa/disable', { password: pw, code: code.trim() }); done(); }); }}>
              <p>{t('twofa.disable.text')}</p>
              <Field label={t('twofa.password')}>{(i) => <TextInput id={i} type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus />}</Field>
              <Field label={t('twofa.disable.code')}>{(i) => <TextInput id={i} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required />}</Field>
              {act.error && <Notice kind="error">{act.error}</Notice>}
              <div className="row"><Button variant="primary" type="submit" disabled={act.pending}>{t('twofa.disable')}</Button><Button onClick={() => setMode('idle')}>{t('common.cancel')}</Button></div>
            </form>
          )}
        </div>
      )}
    </Card>
  );
}

/** Enrolment: password, then QR code + manual key + first code, then the recovery codes (shown once). */
export function TwoFactorEnroll({ onDone, onCancel }: { onDone: () => void; onCancel?: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const act = useAction();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);

  const start = () => act.run(async () => {
    setSetup(await api<TwoFactorSetup>('POST', '/auth/2fa/setup', { password }));
    setPassword('');
  });
  const confirm = () => act.run(async () => {
    const r = await api<{ recovery_codes: string[] }>('POST', '/auth/2fa/enable', { code: code.trim() });
    setCodes(r.recovery_codes);
  });

  if (codes) {
    return (
      <div className="stack">
        <h3>{t('twofa.recovery.title')}</h3>
        <Notice kind="ok">{t('twofa.recovery.text')}</Notice>
        <div className="cs-code"><pre data-testid="recovery-codes">{codes.join('\n')}</pre></div>
        <div className="row">
          <Button icon={<Copy size={16} weight="bold" />} onClick={() => { void navigator.clipboard?.writeText(codes.join('\n')); toast.success('OK'); }}>{t('twofa.copy')}</Button>
          <Button variant="primary" onClick={onDone}>{t('twofa.recovery.saved')}</Button>
        </div>
      </div>
    );
  }

  if (setup) {
    return (
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void confirm(); }}>
        <p>{t('twofa.scan')}</p>
        <QrCode text={setup.uri} />
        <Field label={t('twofa.manual')}>{(i) => <TextInput id={i} className="input--code" readOnly value={setup.secret} onFocus={(e) => e.currentTarget.select()} />}</Field>
        <Field label={t('twofa.confirm')}>{(i) => <TextInput id={i} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={7} autoFocus required />}</Field>
        {act.error && <Notice kind="error">{act.error}</Notice>}
        <div className="row">
          <Button variant="primary" type="submit" disabled={act.pending || !code.trim()}>{t('twofa.activate')}</Button>
          {onCancel && <Button onClick={onCancel}>{t('common.cancel')}</Button>}
        </div>
      </form>
    );
  }

  return (
    <form className="stack" onSubmit={(e) => { e.preventDefault(); void start(); }}>
      <Field label={t('twofa.password')}>{(i) => <TextInput id={i} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus required />}</Field>
      {act.error && <Notice kind="error">{act.error}</Notice>}
      <div className="row">
        <Button variant="primary" type="submit" disabled={act.pending || !password}>{t('twofa.start')}</Button>
        {onCancel && <Button onClick={onCancel}>{t('common.cancel')}</Button>}
      </div>
    </form>
  );
}
