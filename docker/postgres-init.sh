#!/bin/sh
# First start of the postgres container only: the aggregator's own role and database (same password).
set -e
psql -v ON_ERROR_STOP=1 -v pw="$POSTGRES_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE aggregator LOGIN PASSWORD :'pw';
CREATE DATABASE aggregator OWNER aggregator;
SQL
