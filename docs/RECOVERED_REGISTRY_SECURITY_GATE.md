# Restored QR-V registry: legacy schema + API-only privacy gate

Prepared December 29, 2026 for ONEGODIAN, LLC. Originator/founder: One Gregory Onegodian.

## Read-only restoration evidence
The existing Supabase qrv-registry was restored to ACTIVE_HEALTHY, not replaced. Its original public tables qr_objects and qr_audit_log each had zero reported rows and no recorded migration history. Both lacked RLS. Read-only catalog queries confirmed neither anon nor authenticated currently had SELECT/INSERT/UPDATE/DELETE grants on those two tables; therefore RLS disabled was a defense-in-depth gap, not proof of active public access. The observed qr_objects table had eight columns, text QRVID/record_type/issuer/owner/hash/status, unique QRVID, serial primary key, created_at timestamp, and no updated_at. The five-column qr_audit_log has a serial primary key. Do not infer an empty project beyond the inspected public QR-V tables.

## Proposed canonical migration
- Apply the exact registrySchemaSql exported by src/registry-schema.js through a separately approved migration, after confirming the same project and preserving the current schema/backup.
- Keep both existing tables and their records, types, primary keys and unique identifiers. Add missing updated_at and private-by-default privacy_level, preserve historical timestamps without reinterpreting their time zone.
- Create the remaining eleven QR-V tables and existing tenant/billing constraints, without creating a competing registry. No data truncation, reseeding or deletion.
- ENABLE ROW LEVEL SECURITY on the thirteen QR-V relations; revoke PUBLIC, anon and authenticated table and associated serial-sequence grants. No permissive policies. Authorized direct API database identity must be separately provisioned/verified; never give the browser privileged access.
- Readiness fails for missing relations/required columns, RLS disabled or direct browser-role grants. It is not a backup, write privilege or production lifecycle certificate.

## API disclosure contract
Unknown, absent and private privacy status returns only registry validity information; restricted additionally provides issue/expiry dates and deliberately does not expose free-text titles, recipients or hash. Explicit public mode permits the documented public fields; authenticated issuer operations preserve full record detail within existing authorization scope. New issuance defaults to private, rejects unknown privacy values, and includes the privacy decision in the new-record hash. No existing hashes are rewritten. Date-only fields are selected as canonical calendar text; expiry remains correct across timezone offsets and PostgreSQL Date values, and revocation retains precedence. VERIFIED continues to mean registry lifecycle status, not cryptographically verified Ed25519 signature or legal title. Real signer authority, key lifecycle and audit immutability remain release requirements.

## Verification and migration rollback
Isolated PostgreSQL tests cover actual observed legacy DDL, original synthetic records preserved, migration rerun, RLS and grants, invalid digest and privacy, credential roles, and real tenant-scope HTTP issuance/revocation with a local database adapter, quota and cross-tenant denial. No live values were used. Prior application deployment can be rolled back independently; retain the additive schema and privacy protections. Do not drop registry tables after issuance or disable RLS as a workaround. Back up and restore only with a separate approved procedure if needed.

No live schema migration, production API binding, signing credentials, billing activation or production issuance is authorized by this source PR.
