'use client';
import { useRouter } from 'next/navigation';
import { useEffect } from 'react';
import { AuthLayout } from '@/components/Shell';
import { TwoFactorEnroll } from '@/components/TwoFactor';
import { Button } from '@/components/ui';
import { useAuth } from '@/lib/auth';
import { useI18n } from '@/lib/i18n';

/** Forced enrolment (security.require_2fa), same pattern as the forced password change. */
export default function TwoFactorPage() {
  const { t } = useI18n();
  const { me, booting, refresh, logout } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (!booting && !me) router.replace('/login/');
  }, [booting, me, router]);

  return (
    <AuthLayout>
      <div>
        <h1>{t('twofa.required.title')}</h1>
        <p className="muted" style={{ marginTop: 6 }}>{t('twofa.required.text')}</p>
      </div>
      <TwoFactorEnroll onDone={() => void refresh().then(() => router.replace('/'))} />
      <Button variant="ghost" onClick={() => void logout().then(() => router.replace('/login/'))}>{t('nav.logout')}</Button>
    </AuthLayout>
  );
}
