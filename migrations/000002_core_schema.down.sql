-- Destructive rollback: all W2C Crypto Pay data in this database is removed.
DROP SCHEMA IF EXISTS audit CASCADE;
DROP SCHEMA IF EXISTS payments CASCADE;
DROP SCHEMA IF EXISTS wallet CASCADE;
DROP SCHEMA IF EXISTS chain CASCADE;
DROP SCHEMA IF EXISTS merchant CASCADE;
DROP SCHEMA IF EXISTS pricing CASCADE;
DROP SCHEMA IF EXISTS auth CASCADE;
DROP SCHEMA IF EXISTS infra CASCADE;

-- citext and pgcrypto may be shared by other extensions/apps, so rollback
-- deliberately leaves them installed.
