const ALLOWED_INTERNAL_ROUTES: RegExp[] = [
  /^\/$/,
  /^\/workspace$/,
  /^\/results$/,
  /^\/results\/[A-Za-z0-9_-]{1,80}$/,
  /^\/dashboard$/,
  /^\/archives$/,
  /^\/saved$/,
  /^\/settings$/,
  /^\/community$/,
  /^\/privacy$/,
  /^\/about$/,
  /^\/demo-dossier$/,
  /^\/design-system$/,
];

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function resolveSafeInternalRedirect(
  rawFrom: unknown,
  fallback = '/dashboard'
): string {
  if (typeof rawFrom !== 'string') return fallback;
  const trimmed = rawFrom.trim();
  if (
    !trimmed ||
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('\\') ||
    trimmed.includes('@') ||
    hasControlChars(trimmed) ||
    /%2f|%5c/i.test(trimmed)
  ) {
    return fallback;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, 'https://jobguard.local');
  } catch {
    return fallback;
  }

  if (parsed.origin !== 'https://jobguard.local') {
    return fallback;
  }

  const normalizedPath = parsed.pathname;
  if (!ALLOWED_INTERNAL_ROUTES.some((pattern) => pattern.test(normalizedPath))) {
    return fallback;
  }

  return `${normalizedPath}${parsed.search}`;
}
