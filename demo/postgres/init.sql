-- Demo PostgreSQL schema illustrating authoritative Database-level RBAC isolation.
-- `warroom_readonly` can ONLY SELECT from curated, PII-free views and has ZERO
-- privileges on raw customer/payment tables or any write operations.

CREATE TABLE raw_customers (
    customer_id SERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    card_last4 TEXT NOT NULL,
    phone TEXT NOT NULL
);

CREATE TABLE raw_promo_codes (
    code TEXT PRIMARY KEY,
    discount_type TEXT NOT NULL CHECK (discount_type IN ('percent', 'fixed_amount')),
    percent INTEGER,
    fixed_cents INTEGER,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE raw_checkout_events (
    event_id SERIAL PRIMARY KEY,
    trace_id TEXT NOT NULL,
    customer_id INTEGER NOT NULL REFERENCES raw_customers(customer_id),
    promo_code TEXT REFERENCES raw_promo_codes(code),
    http_status INTEGER NOT NULL,
    error_code TEXT,
    subtotal_cents INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed fake sensitive customer rows (strictly off-limits to warroom_readonly)
INSERT INTO raw_customers (full_name, email, card_last4, phone) VALUES
    ('Alice Smith', 'alice.smith@acme.test', '4242', '+1-555-0101'),
    ('Bob Jones', 'bob.jones@acme.test', '1881', '+1-555-0102'),
    ('Carol Diaz', 'carol.diaz@acme.test', '9012', '+1-555-0103');

-- Seed promo codes: SAVE20 is fixed_amount with percent=NULL (triggers pricing.py TypeError)
INSERT INTO raw_promo_codes (code, discount_type, percent, fixed_cents, active) VALUES
    ('WELCOME10', 'percent', 10, NULL, TRUE),
    ('VIP15', 'percent', 15, NULL, TRUE),
    ('SAVE20', 'fixed_amount', NULL, 2000, TRUE);

-- Seed checkout telemetry: WELCOME10 succeeds; SAVE20 triggers repeated HTTP 500s
INSERT INTO raw_checkout_events (trace_id, customer_id, promo_code, http_status, error_code, subtotal_cents) VALUES
    ('trace-checkout-9f400', 1, 'WELCOME10', 200, NULL, 8500),
    ('trace-checkout-9f401', 2, 'VIP15', 200, NULL, 12000),
    ('trace-checkout-9f41a', 1, 'SAVE20', 500, 'PRICING_TYPE_ERROR', 9500),
    ('trace-checkout-9f41b', 2, 'SAVE20', 500, 'PRICING_TYPE_ERROR', 6400),
    ('trace-checkout-9f41c', 3, 'SAVE20', 500, 'PRICING_TYPE_ERROR', 4900),
    ('trace-checkout-9f41d', 1, 'SAVE20', 500, 'PRICING_TYPE_ERROR', 15000);

-- Curated, PII-free views exposed to Incident Warroom
CREATE VIEW v_checkout_errors_summary AS
SELECT
    promo_code,
    http_status,
    error_code,
    COUNT(*)::INTEGER AS event_count,
    MIN(trace_id) AS sample_trace_id
FROM raw_checkout_events
GROUP BY promo_code, http_status, error_code
ORDER BY event_count DESC;

CREATE VIEW v_active_promo_codes AS
SELECT
    code,
    discount_type,
    percent,
    fixed_cents
FROM raw_promo_codes
WHERE active = TRUE
ORDER BY code;

-- Least-privilege read-only role with zero access to raw PII tables
CREATE ROLE warroom_readonly LOGIN PASSWORD 'warroom_readonly_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO warroom_readonly;
GRANT SELECT ON v_checkout_errors_summary, v_active_promo_codes TO warroom_readonly;
