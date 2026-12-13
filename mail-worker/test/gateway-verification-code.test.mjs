import assert from 'node:assert/strict';
import test from 'node:test';
import { extractVerificationCode } from '../src/gateway-verification-code.mjs';

test('extracts an English verification code', () => {
  assert.equal(
    extractVerificationCode('Security notice', 'Your verification code is 483921. It expires in 10 minutes.'),
    '483921'
  );
});

test('extracts a Chinese verification code with separators', () => {
  assert.equal(
    extractVerificationCode('登录验证', '验证码：482 917，十分钟内有效。'),
    '482917'
  );
});

test('extracts an alphanumeric OTP', () => {
  assert.equal(
    extractVerificationCode('One-time password', 'Your one-time password is A7B9C2 for login.'),
    'A7B9C2'
  );
});

test('accepts an exact numeric subject fallback', () => {
  assert.equal(extractVerificationCode('654321', 'Use the code above.'), '654321');
});

test('can use pre-converted HTML text without returning HTML', () => {
  assert.equal(
    extractVerificationCode('Confirm login', '', 'Your login code: 731944\nThis code expires soon.'),
    '731944'
  );
});

test('does not guess unrelated dates, prices, or years', () => {
  assert.equal(
    extractVerificationCode(
      'Your verification code expires in 2026',
      'Order 884422 costs 1299 USD and arrives on 2027-02-19.'
    ),
    null
  );
});

test('rejects overly long unlabeled token sequences', () => {
  assert.equal(
    extractVerificationCode('Hello', 'Reference 123456789012345 should not be used.'),
    null
  );
});
