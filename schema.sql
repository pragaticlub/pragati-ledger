-- Global Group Settings
CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    group_name TEXT DEFAULT 'Pragati Ledger',
    monthly_saving_amount REAL DEFAULT 1000,
    max_loan_savings_pct REAL DEFAULT 200,
    emi_loan_max REAL DEFAULT 200000,
    flex_loan_max REAL DEFAULT 100000,
    opening_corpus_adjustment REAL DEFAULT 0,
    admin_pin TEXT DEFAULT '1234',
    admin_email TEXT DEFAULT 'pragatiparaclub@gmail.com',
    google_client_id TEXT DEFAULT '',
    exit_profit_share_mode TEXT DEFAULT 'EQUAL',
    meeting_day INTEGER DEFAULT 15,
    prev_meeting_day INTEGER DEFAULT 15,
    meeting_day_effective_from TEXT DEFAULT '2015-01',
    ledger_start_month TEXT DEFAULT '2027-01',
    razorpay_key_id TEXT DEFAULT '',
    app_mode TEXT DEFAULT 'DRAFT' -- 'DRAFT' (testing/simulation, no audit trail) or 'PROD' (live official ledger with full audit trail)
);

INSERT OR IGNORE INTO settings (id) VALUES (1);

-- Effective-Dated Rate & Penalty Schedule Table
CREATE TABLE IF NOT EXISTS rate_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_type TEXT NOT NULL CHECK (rule_type IN (
        'EMI_RATE_PA',
        'FLEX_RATE_PM',
        'LATE_SAVINGS_PENALTY',
        'LATE_INT_PENALTY',
        'ABSENCE_FINE',
        'FORECLOSURE_PENALTY'
    )),
    rate_value REAL NOT NULL,
    effective_from TEXT NOT NULL, -- YYYY-MM-DD (inclusive)
    effective_to TEXT,            -- YYYY-MM-DD (inclusive, NULL means open-ended/current)
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Seed Default Initial Rules (Effective from 2015-01-01, Open-Ended)
INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'EMI_RATE_PA', 10.0, '2015-01-01', NULL, 'Default 10% p.a. reducing EMI rate'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'EMI_RATE_PA');

INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'FLEX_RATE_PM', 1.0, '2015-01-01', NULL, 'Default 1% per month on outstanding principal'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'FLEX_RATE_PM');

INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'LATE_SAVINGS_PENALTY', 10.0, '2015-01-01', NULL, '10% late payment fine per missing month on Monthly Savings'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'LATE_SAVINGS_PENALTY');

INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'LATE_INT_PENALTY', 5.0, '2015-01-01', NULL, '5% late payment fine on unpaid EMI & Monthly Loan'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'LATE_INT_PENALTY');

INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'ABSENCE_FINE', 100.0, '2015-01-01', NULL, 'Rs 100 fine for missing monthly meeting'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'ABSENCE_FINE');

INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
SELECT 'FORECLOSURE_PENALTY', 0.0, '2015-01-01', NULL, '0% foreclosure penalty (configurable)'
WHERE NOT EXISTS (SELECT 1 FROM rate_schedules WHERE rule_type = 'FORECLOSURE_PENALTY');

-- Members Table
CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    historical_savings REAL DEFAULT 0,
    active INTEGER DEFAULT 1,
    is_approved INTEGER DEFAULT 1,
    google_sub TEXT,
    avatar_url TEXT,
    exit_date TEXT,
    exit_payout REAL DEFAULT 0,
    exit_notes TEXT
);

-- Loans Table
CREATE TABLE IF NOT EXISTS loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id INTEGER NOT NULL,
    loan_type TEXT NOT NULL CHECK (loan_type IN ('EMI', 'FLEX')),
    principal_amount REAL NOT NULL,
    outstanding_principal REAL NOT NULL,
    interest_rate REAL NOT NULL,
    use_dynamic_rate INTEGER DEFAULT 1, -- 1 = follow effective-dated schedule, 0 = lock rate at sanction
    tenure_months INTEGER DEFAULT 0,
    emi_amount REAL DEFAULT 0,
    start_date TEXT NOT NULL,
    status TEXT DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'CLOSED', 'FORECLOSED')),
    FOREIGN KEY (member_id) REFERENCES members(id)
);

-- Loan Payments & Prepayments Log
CREATE TABLE IF NOT EXISTS loan_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    loan_id INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    payment_type TEXT NOT NULL CHECK (payment_type IN ('PREPAYMENT', 'FORECLOSURE', 'REGULAR_EMI', 'FLEX_INTEREST')),
    amount_principal REAL DEFAULT 0,
    amount_interest REAL DEFAULT 0,
    amount_penalty REAL DEFAULT 0,
    total_paid REAL NOT NULL,
    payment_date TEXT NOT NULL,
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (loan_id) REFERENCES loans(id),
    FOREIGN KEY (member_id) REFERENCES members(id)
);

-- Member Exit Settlements Log
CREATE TABLE IF NOT EXISTS member_exits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id INTEGER NOT NULL,
    exit_date TEXT NOT NULL,
    total_savings REAL NOT NULL,
    profit_share REAL NOT NULL,
    loan_deduction REAL NOT NULL,
    dues_deduction REAL NOT NULL,
    net_payout REAL NOT NULL,
    payout_mode TEXT,
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (member_id) REFERENCES members(id)
);

-- Monthly Ledger & Attendance
CREATE TABLE IF NOT EXISTS monthly_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cycle_month TEXT NOT NULL, -- YYYY-MM
    member_id INTEGER NOT NULL,
    attended INTEGER DEFAULT 1,
    saving_due REAL DEFAULT 1000,
    saving_paid REAL DEFAULT 0,
    loan_principal_due REAL DEFAULT 0,
    loan_principal_paid REAL DEFAULT 0,
    loan_interest_due REAL DEFAULT 0,
    loan_interest_paid REAL DEFAULT 0,
    applied_interest_rate_info TEXT,
    late_penalty_due REAL DEFAULT 0,
    late_penalty_paid REAL DEFAULT 0,
    applied_penalty_pct REAL DEFAULT 0,
    absence_fine_due REAL DEFAULT 0,
    absence_fine_paid REAL DEFAULT 0,
    applied_absence_fine_rate REAL DEFAULT 0,
    interest_late_applied INTEGER DEFAULT 0,
    status TEXT DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PARTIAL', 'PAID')),
    paid_date TEXT,
    UNIQUE(cycle_month, member_id),
    FOREIGN KEY (member_id) REFERENCES members(id)
);

-- Auth Sessions Table
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_type TEXT NOT NULL, -- 'ADMIN' or 'MEMBER'
    member_id INTEGER,
    email TEXT NOT NULL,
    name TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Audit Trail Table
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    user_id INTEGER,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL,
    entity_id INTEGER,
    details TEXT NOT NULL
);

-- Payment Requests & Online / Cash Reference Verification Queue
CREATE TABLE IF NOT EXISTS payment_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id INTEGER NOT NULL,
    cycle_month TEXT NOT NULL,
    payment_mode TEXT NOT NULL CHECK (payment_mode IN ('CASH', 'PHONEPE', 'UPI', 'BANK_TRANSFER', 'RAZORPAY')),
    reference_id TEXT DEFAULT '',
    razorpay_order_id TEXT DEFAULT '',
    razorpay_payment_id TEXT DEFAULT '',
    amount REAL NOT NULL,
    saving_amount REAL DEFAULT 0,
    loan_principal_amount REAL DEFAULT 0,
    loan_interest_amount REAL DEFAULT 0,
    late_penalty_amount REAL DEFAULT 0,
    absence_fine_amount REAL DEFAULT 0,
    notes TEXT DEFAULT '',
    status TEXT DEFAULT 'PENDING_VERIFICATION' CHECK (status IN ('PENDING_VERIFICATION', 'APPROVED', 'REJECTED')),
    reviewed_by TEXT DEFAULT '',
    reviewed_at TEXT DEFAULT '',
    review_notes TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (member_id) REFERENCES members(id)
);
