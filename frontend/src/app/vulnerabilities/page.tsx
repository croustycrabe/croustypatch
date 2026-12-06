'use client';
import { useRouter } from 'next/navigation';
import { useEffect } from 'react';

// The Vulnerabilities page is gone (0.11.0): severity now shows on the package lists. Old bookmarks land on the dashboard.
export default function Page() {
  const router = useRouter();
  useEffect(() => { router.replace('/'); }, [router]);
  return null;
}
