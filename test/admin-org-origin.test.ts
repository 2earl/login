import { describe, expect, it } from 'vitest';
import { originText } from '../src/admin-pages';

describe('where an organization came from', () => {
  it('names the app or the path', () => {
    expect(originText(null)).toBe('Created on login.2earl.com');
    expect(originText('invitation')).toBe('Created from an invitation to set one up');
    expect(originText('kyc:self_service')).toBe('Created when signing up on 2earl KYC');
    expect(originText('kyc')).toBe('Created on 2earl KYC’s invitation');
  });
});
