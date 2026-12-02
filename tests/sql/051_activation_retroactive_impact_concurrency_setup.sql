\set ON_ERROR_STOP on
\set sql050_continue 1
\ir 050_activation_revocation_health.sql
\unset sql050_continue

-- Commit only the prerequisite activation, revocation, and separated duties.
-- The concurrency verifier must start with no impact assessment row so that
-- both sessions exercise the first-write path instead of replaying SQL051.
CREATE ROLE sql051_assessor LOGIN IN ROLE w2cpay_activation_impact_assessor;
CREATE ROLE sql051_approver LOGIN IN ROLE w2cpay_activation_impact_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
('00000000-0000-7000-8000-000000005101','sql051_assessor','sql051a@example.invalid',repeat('a',32),true),
('00000000-0000-7000-8000-000000005102','sql051_approver','sql051p@example.invalid',repeat('p',32),true);
INSERT INTO chain.chain_activation_impact_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
('sql051_assessor','00000000-0000-7000-8000-000000005101','ASSESSOR',decode(repeat('51',32),'hex')),
('sql051_approver','00000000-0000-7000-8000-000000005102','APPROVER',decode(repeat('52',32),'hex'));
RESET ROLE;
COMMIT;

\echo 'SQL051 activation impact concurrency prerequisites: READY'
