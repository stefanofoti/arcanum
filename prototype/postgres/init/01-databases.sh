#!/bin/sh
# One Postgres server for the prototype. In production Keycloak has its own
# central server (WP 1.1) and each instance's Postgres holds that instance's
# Arcanum database (decision 39, WP 2.16). Here the two Arcanum databases
# stand for two instances: each has its own role, and neither role can
# connect to the other's database.
set -eu
kc_pw=$(cat /run/secrets/keycloak_db_password)
shared_pw=$(cat /run/secrets/arcanum_shared-instance_db_password)
acme_pw=$(cat /run/secrets/arcanum_customer-acme_db_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<SQL
CREATE ROLE keycloak LOGIN PASSWORD '${kc_pw}';
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE keycloak FROM PUBLIC;

-- Arcanum of shared-instance.
CREATE ROLE arcanum LOGIN PASSWORD '${shared_pw}';
-- Section 6.8 and 7.2: every Arcanum transaction is shorter than 2 seconds.
ALTER ROLE arcanum SET transaction_timeout = '2s';
CREATE DATABASE arcanum OWNER arcanum;
REVOKE CONNECT ON DATABASE arcanum FROM PUBLIC;

-- Arcanum of customer-acme.
CREATE ROLE arcanum_acme LOGIN PASSWORD '${acme_pw}';
ALTER ROLE arcanum_acme SET transaction_timeout = '2s';
CREATE DATABASE arcanum_acme OWNER arcanum_acme;
REVOKE CONNECT ON DATABASE arcanum_acme FROM PUBLIC;
SQL
