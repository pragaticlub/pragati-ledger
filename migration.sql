-- Migration for 200% savings loan rule, member exit settlement, and partial loan prepayments

ALTER TABLE settings ADD COLUMN max_loan_savings_pct REAL DEFAULT 200;
ALTER TABLE settings ADD COLUMN exit_profit_share_mode TEXT DEFAULT 'EQUAL';

ALTER TABLE members ADD COLUMN exit_date TEXT;
ALTER TABLE members ADD COLUMN exit_payout REAL DEFAULT 0;
ALTER TABLE members ADD COLUMN exit_notes TEXT;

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
