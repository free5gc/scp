CREATE TABLE IF NOT EXISTS subscription_authentication_status (
    ue_id text PRIMARY KEY,
    doc jsonb NOT NULL CHECK (jsonb_typeof(doc) = 'object')
);
