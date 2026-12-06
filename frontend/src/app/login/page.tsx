'use client';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { AuthLayout } from '@/components/Shell';
import { Button, Field, Notice, TextInput } from '@/components/ui';
import { ApiError } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useI18n } from '@/lib/i18n';
import type { Me } from '@/lib/types';

/** Where a freshly signed-in user lands: the forced screens come first. */
function destination(m: Me): string {
  if (m.must_change_password) return '/password/';
  if (m.mfa_enroll_required) return '/two-factor/';
  return '/';
}

export default function LoginPage() {
  const { t } = useI18n();
  const { me, booting, login, verify2fa } = useAuth();
  const router = useRouter();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  /** set once the password was right and the account asks for a second factor */
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [failure, setFailure] = useState<'invalid' | 'locked' | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    if (!booting && me) router.replace(destination(me));
  }, [booting, me, router]);

  const fail = (err: unknown) => setFailure(err instanceof ApiError && err.status === 429 ? 'locked' : 'invalid');

  if (mfaToken) {
    return (
      <AuthLayout>
        <div>
          <h1>{t('login.2fa.title')}</h1>
          <p className="muted" style={{ marginTop: 6 }}>{t('login.2fa.hint')}</p>
        </div>
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            setFailure(null);
            setPending(true);
            try {
              const m = await verify2fa(mfaToken, code.trim());
              router.replace(destination(m));
            } catch (err) {
              fail(err);
            } finally {
              setPending(false);
            }
          }}
        >
          <Field label={t('login.2fa.code')}>{(id) => <TextInput id={id} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="text" autoFocus required />}</Field>
          {failure && <Notice kind="error">{failure === 'locked' ? t('login.locked') : t('login.2fa.invalid')}</Notice>}
          <Button variant="primary" type="submit" disabled={pending || !code.trim()} style={{ width: '100%', height: 40 }}>{t('login.2fa.submit')}</Button>
          <Button variant="ghost" onClick={() => { setMfaToken(null); setCode(''); setPassword(''); setFailure(null); }}>{t('login.2fa.back')}</Button>
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <div>
        <h1>{t('login.title')}</h1>
        <p className="muted" style={{ marginTop: 6 }}>{t('login.subtitle')}</p>
      </div>
      <form
        className="stack"
        onSubmit={async (e) => {
          e.preventDefault();
          setFailure(null);
          setPending(true);
          try {
            const r = await login(username.trim(), password);
            if ('mfa_required' in r) setMfaToken(r.mfa_token);
            else router.replace(destination(r));
          } catch (err) {
            fail(err);
          } finally {
            setPending(false);
          }
        }}
      >
        <Field label={t('login.username')}>{(id) => <TextInput id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required />}</Field>
        <Field label={t('login.password')}>{(id) => <TextInput id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}</Field>
        {failure && <Notice kind="error">{failure === 'locked' ? t('login.locked') : t('login.invalid')}</Notice>}
        <Button variant="primary" type="submit" disabled={pending || !username || !password} style={{ width: '100%', height: 40 }}>{t('login.submit')}</Button>
      </form>
    </AuthLayout>
  );
}
