# Database Migration Notes (Milestone 2)

## 1. Migration Strategy
Migration **Version 2 (`unified_profile_schema_and_provenance`)** extends both SQLite (`src/opentrace/storage/migrations/runner.py`) and PostgreSQL (`src/opentrace/storage/postgres.py`) non-destructively.

All existing v1 tables (`users`, `investigations`, `password_resets`, `audit_events`) and existing investigation records are preserved intact.

---

## 2. New Tables & Indexes
1. **`profiles`**
   - Primary Key: `profile_id`
   - Foreign Key: `investigation_id -> investigations(id) ON DELETE CASCADE`
   - Indexes: `idx_profiles_platform`, `idx_profiles_username`, `idx_profiles_investigation`
2. **`profile_observations`**
   - Primary Key: `observation_id`
   - Foreign Key: `profile_id -> profiles(profile_id) ON DELETE CASCADE`
   - Indexes: `idx_obs_profile`, `idx_obs_field`
3. **`intelligence_sources`**
   - Composite Primary Key: `(source_id, profile_id)`
   - Foreign Key: `profile_id -> profiles(profile_id) ON DELETE CASCADE`
4. **`profile_relationships`**
   - Primary Key: `relationship_id`
   - Foreign Keys: `source_profile_id -> profiles(profile_id) ON DELETE CASCADE`, `target_profile_id -> profiles(profile_id) ON DELETE CASCADE`
   - Indexes: `idx_rel_source`, `idx_rel_target`

---

## 3. Idempotency & Compatibility
- All statements use `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`.
- `schema_migrations` tracks applied versions (`version = 2`), guaranteeing idempotent re-runs on both SQLite and PostgreSQL.
- `ON DELETE CASCADE` ensures data retention and user/investigation deletion workflows clean up dependent profile records automatically.
