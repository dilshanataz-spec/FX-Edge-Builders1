# FX Edge Builders — Firestore Security Specification

## 1. Data Invariants

1. **Private Profile Ownership**: A `/users/{userId}` document can only be read, created, or updated by the authenticated user whose `request.auth.uid == userId`. Collection listing on `/users` is strictly denied to prevent PII (`email`) scraping.
2. **Trade Ownership & Master Gate**: Every `/users/{userId}/trades/{tradeId}` document must have a parent `/users/{userId}` document owned by `request.auth.uid`, and `ownerId` must match both `request.auth.uid` and the path wildcard `userId`.
3. **Immutable Identity & Timestamps**: `uid`, `ownerId`, `id`, and `createdAt` can never be mutated on update. `createdAt` on create and `updatedAt` on create/update must strictly equal `request.time`.
4. **No Open Trade P&L Forgery**: When `outcome == 'Open'`, `pnl` must equal `0`.
5. **Bounded Types & Strict Keys**: Every string field enforces `.size()` limits, IDs match `^[a-zA-Z0-9_\-]+$`, symbols match `^[A-Z0-9./_\-]+$`, dates match `YYYY-MM-DD`, and `create` blocks enforce both `hasAll` and `hasOnly` to reject shadow fields.
6. **Verified Writes & Action-Based Updates**: All writes require `request.auth.token.email_verified == true`, and updates strictly validate `affectedKeys().hasOnly(...)`.
7. **Secure List Queries**: `allow list` on `/users/{userId}/trades` enforces `resource.data.ownerId == request.auth.uid` in addition to `userId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Cross-User Profile Read**: User B calls `get /users/userA`. Expected: `PERMISSION_DENIED`.
2. **User Directory Scrape**: User A calls `list /users`. Expected: `PERMISSION_DENIED`.
3. **Shadow Field Injection on Profile**: User A creates `/users/userA` with `{ ...validProfile, isAdmin: true }`. Expected: `PERMISSION_DENIED`.
4. **Unverified Email Write**: User A (`email_verified: false`) creates `/users/userA`. Expected: `PERMISSION_DENIED`.
5. **Spoofed UID on Profile**: User A creates `/users/userA` with `{ ...validProfile, uid: 'userB' }`. Expected: `PERMISSION_DENIED`.
6. **Client Timestamp Forgery**: User A creates `/users/userA/trades/tr_1` with `createdAt: new Date('2020-01-01')`. Expected: `PERMISSION_DENIED`.
7. **Orphaned Trade Creation**: User A creates `/users/userA/trades/tr_1` before `/users/userA` exists. Expected: `PERMISSION_DENIED`.
8. **ID Poisoning**: User A creates `/users/userA/trades/bad$id with spaces`. Expected: `PERMISSION_DENIED`.
9. **Cross-Tenant Trade Read/List**: User B queries `/users/userA/trades` with `where('ownerId', '==', 'userA')`. Expected: `PERMISSION_DENIED`.
10. **Open Trade Non-Zero P&L**: User A creates trade with `{ outcome: 'Open', pnl: 500 }`. Expected: `PERMISSION_DENIED`.
11. **Keynote Denial-of-Wallet Overflow**: User A creates trade with `keynote` string of 10,000 characters. Expected: `PERMISSION_DENIED`.
12. **Immutable Owner Tampering**: User A updates trade changing `ownerId` from `'userA'` to `'userB'`. Expected: `PERMISSION_DENIED`.
