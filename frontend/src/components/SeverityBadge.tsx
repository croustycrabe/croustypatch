'use client';
import { Tag, type Tone } from '@/components/ui';
import { useI18n } from '@/lib/i18n';
import type { Severity } from '@/lib/types';

const TONE: Record<Severity, Tone | undefined> = { none: undefined, low: 'info', medium: 'warn', high: 'danger', critical: 'danger' };

/** Small badge for the severity of a pending update: critical and high are red, medium amber, low blue, "none" a plain "update". */
export function SeverityBadge({ severity }: { severity?: Severity }) {
  const { t } = useI18n();
  const s = severity ?? 'none';
  return <span data-severity={s}><Tag tone={TONE[s]}>{t(`sev.${s}`)}</Tag></span>;
}
