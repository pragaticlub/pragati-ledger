DELETE FROM loan_payments;
DELETE FROM loans;
DELETE FROM monthly_ledger;
DELETE FROM member_exits;
UPDATE members SET historical_savings = 0, exit_date = NULL, exit_payout = 0, exit_notes = NULL, active = 1;
UPDATE settings SET opening_corpus_adjustment = 0;
