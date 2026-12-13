const MAX_INPUT = 32768;
const LABELS = [
  'verification code', 'security code', 'login code', 'confirmation code',
  'one-time code', 'one time code', 'one-time password', 'passcode', 'otp',
  '验证码', '校验码', '确认码', '动态码', '一次性密码'
];
const FALLBACK_LABEL = /\bcode\b/i;
const SUBJECT_ONLY = /^(?:your\s+)?(?:code\s*[:：-]?\s*)?([0-9]{4,8})$/i;

function candidate(value) {
  const compact = String(value ?? '').replace(/[\s-]+/g, '');
  if (/^[0-9]{4,8}$/.test(compact)) return compact;
  if (/^[A-Za-z0-9]{6,8}$/.test(compact)
      && /[0-9]/.test(compact) && /[A-Za-z]/.test(compact)) {
    return compact.toUpperCase();
  }
  return null;
}

function escaped(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function labeledText(text, label) {
  const pattern = new RegExp(
    escaped(label)
      + '\\s*(?:is|are|为|是|[:：=])?\\s*'
      + '([0-9]{3}[\\s-]?[0-9]{3}|[0-9]{4,8}|[A-Za-z0-9]{6,8})',
    'gi'
  );
  for (const match of text.matchAll(pattern)) {
    const value = candidate(match[1]);
    if (value) return value;
  }
  return null;
}

export function extractVerificationCode(subject, text, htmlText = '') {
  const safeSubject = String(subject ?? '').slice(0, 1000).trim();
  const combined = [
    safeSubject,
    String(text ?? ''),
    String(htmlText ?? '')
  ].join('\n').slice(0, MAX_INPUT);

  const exactSubject = safeSubject.match(SUBJECT_ONLY);
  if (exactSubject && candidate(exactSubject[1])) return candidate(exactSubject[1]);

  for (const label of LABELS) {
    const value = labeledText(combined, label);
    if (value) return value;
  }
  return labeledText(combined, 'code') || null;
}
