# Pragati Ledger — Cloudflare Workers + D1 Group Savings & Credit System

A zero-cost, serverless web application built for managing **Pragati Ledger (Savings & Credit Club)** with **Google OAuth Authentication**, **Role-Based Access Control (Admin vs. Member)**, **Effective-Dated Interest Rates**, loan guardrails, flexible partial prepayment & foreclosure, live member equity tracking, and automated member exit payouts.

---

## Authentication & Role-Based Access Control (RBAC)

### 1. Google OAuth for Members
- Members sign in with their Google account via the official **Google Identity Services (GIS)** button.
- **Admin Pre-Approval & Gmail Matching:**
  - The Administrator can pre-add members with their Name, Phone, and **Google Account Email (Gmail)** in the **Members** tab.
  - Pre-added members are marked as `is_approved = 1` immediately. When that user signs in via Google OAuth, the system matches their Gmail, automatically links their Google profile, and grants **immediate access to the Member Portal** without any approval delays.
- **Admin Approval Gate for Walk-in Users:**
  - If a user signs in via Google OAuth who was not pre-added by Admin, their account is registered with `is_approved = 0` (Pending Approval).
  - The Admin Dashboard instantly displays a prominent **🔔 Pending Member Access Requests Banner** right at the top of the screen with 1-click **Approve** and **Reject** buttons.
  - In the Admin Panel (**Members** tab), a dedicated **⏳ Pending Google OAuth Access Requests** card displays the applicant's Google avatar, name, and email for approval.
- **Fast Simulation / Dev Sign-In:**
  - For local testing, the login screen's member selector dynamically loads all members directly from the database, allowing instant simulation of Google OAuth sign-in for any registered or pending account.

### 2. Member Portal (Read-Only Experience)
- Members **cannot make any changes to configuration, sanction loans, or execute exits/foreclosures**.
- When logged in as a Member:
  - **My Personal Savings:** Accumulated historical and monthly savings paid + maximum borrowing cap (200%).
  - **My Group Profit Share:** Share of interest & fines earned by the club.
  - **My Active Loans:** Shows sanctioned amount, outstanding balance, monthly installment, and interest rate for loans belonging to this member.
  - **My Current Demands & Ledger History:** Breakdown of monthly savings due and past payment statements.
  - **Club Financial Health (Read-Only):** Transparent read-only summary of the club's net worth, liquid cash, and active loans deployed.

### 3. Administrator Portal (Full Control)
- Authenticated via **Admin Password/PIN** (default: `1234`) or a designated Admin Google Account email (`admin_email`).
- Only the Admin can:
  - Modify group configuration, savings amount, borrowing multipliers, and Google Client ID.
  - Add, edit, approve, or revoke member access.
  - Disburse new loans (subject to 200% savings limit and 1-loan-per-category guardrails).
  - Execute partial prepayments (reduce tenure vs. reduce EMI) and full foreclosures.
  - Record monthly meeting attendance and collections (including **multi-member selection & 1-click bulk collection**).
  - Process member exits & settlement payouts.
  - Simulate group dissolution and closure.

---

## Multi-Member Select & Bulk Collection

In monthly meetings, collecting savings and loan installments one-by-one is tedious. Sangha Ledger features **Multi-Member Select and Bulk Collection**:
- **Row Selection Checkboxes:** Select any combination of members in the Monthly Meeting Attendance & Collections table.
- **Master "Select All" Checkbox:** Instantly select or deselect all members in the current cycle.
- **Floating Bulk Action Bar:** Pops up dynamically at the top of the ledger table indicating:
  - Total number of members selected.
  - Aggregated dues payable for all selected members.
  - **"Bulk Collect for Selected Members"** button and **"Clear Selection"** button.
- **Bulk Collection Review Modal:**
  - Displays summary chips: Selected Count, Total Savings, Total Loans Dues, and Grand Total to collect.
  - Set collection payment date.
  - Attendance toggle (sets all selected as present by default, avoiding absence fines).
  - Detailed scrollable table showing each selected member's savings, principal, interest, fines, and total dues with individual checkboxes.
  - One-click **"Confirm & Collect (₹X,XXX)"** calls `POST /api/ledger/bulk-collect` which records attendance, writes payments, marks records as `PAID`, adjusts active loan balances, and credits group cash in a single atomic batch.

---

## Key Financial Guardrails

1. **Max 1 Active Loan per Category:**
   - At most 1 active **Term EMI** loan and 1 active **Flex** loan per member.
2. **200% Savings Limit Rule:**
   - Loan amount cannot exceed 200% (configurable) of the member's total savings.
3. **Cash in Hand Liquidity Check:**
   - Loans can only be disbursed if the group has sufficient liquid cash in hand.
4. **Rate Changes: Older Loans vs. New Loans Choice:**
   - When updating interest rates, Admin chooses whether to apply to new loans only or also update existing active loans.

---

## Running Locally

1. **Start the local server on port 8788:**
   ```bash
   npm run dev
   ```
   Open `http://localhost:8788` in your browser.

2. **Login Options:**
   - **Admin Access:** Enter Admin PIN `1234` in the Admin section.
   - **Member Simulation:** Select `Member 1 (member1@example.com)` in the Fast Member Sign-In dropdown.
   - **Google OAuth:** Configure your `Google OAuth Client ID` in the **Rules & Config** tab or in `wrangler.toml`.
