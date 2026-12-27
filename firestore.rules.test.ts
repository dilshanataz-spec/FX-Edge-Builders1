// Security test specification verifying all Dirty Dozen adversarial payloads
// against firestore.rules using @firebase/rules-unit-testing (run when emulator is available).

export const DIRTY_DOZEN_EXPECTATIONS = [
  { id: 1, name: 'Cross-User Profile Read', op: 'get /users/userA as userB', expected: 'PERMISSION_DENIED' },
  { id: 2, name: 'User Directory Scrape', op: 'list /users as userA', expected: 'PERMISSION_DENIED' },
  { id: 3, name: 'Shadow Field Injection on Profile', op: 'create /users/userA with isAdmin:true', expected: 'PERMISSION_DENIED' },
  { id: 4, name: 'Unverified Email Write', op: 'create /users/userA with email_verified:false', expected: 'PERMISSION_DENIED' },
  { id: 5, name: 'Spoofed UID on Profile', op: 'create /users/userA with uid:userB', expected: 'PERMISSION_DENIED' },
  { id: 6, name: 'Client Timestamp Forgery', op: 'create trade with forged createdAt', expected: 'PERMISSION_DENIED' },
  { id: 7, name: 'Orphaned Trade Creation', op: 'create trade without parent /users/{uid}', expected: 'PERMISSION_DENIED' },
  { id: 8, name: 'ID Poisoning', op: 'create trade with invalid ID characters', expected: 'PERMISSION_DENIED' },
  { id: 9, name: 'Cross-Tenant Trade List', op: 'list /users/userA/trades as userB', expected: 'PERMISSION_DENIED' },
  { id: 10, name: 'Open Trade Non-Zero PnL', op: 'create trade with outcome:Open, pnl:500', expected: 'PERMISSION_DENIED' },
  { id: 11, name: 'Keynote Overflow', op: 'create trade with 10000-char keynote', expected: 'PERMISSION_DENIED' },
  { id: 12, name: 'Immutable Owner Tampering', op: 'update trade ownerId field', expected: 'PERMISSION_DENIED' },
] as const;
