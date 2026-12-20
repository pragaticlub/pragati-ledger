import { COMPILED_CSS } from "./styles.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/styles.css" && request.method === "GET") {
      return new Response(COMPILED_CSS, {
        headers: {
          "Content-Type": "text/css;charset=UTF-8",
          "Cache-Control": "public, max-age=3600",
        },
      });
    }

    if ((path === "/" || path === "/admin") && request.method === "GET") {
      let clientId = env.GOOGLE_CLIENT_ID || "";
      let groupName = "Pragati Ledger";
      try {
        const settings = await env.DB.prepare("SELECT * FROM settings WHERE id = 1").first();
        if (settings) {
          if (settings.google_client_id) clientId = settings.google_client_id;
          if (settings.group_name) groupName = settings.group_name;
        }
      } catch (e) {}

      const html = HTML_UI
        .replace(/__GOOGLE_CLIENT_ID__/g, clientId)
        .replace(/__GROUP_NAME__/g, groupName);

      return new Response(html, {
        headers: { "Content-Type": "text/html;charset=UTF-8" },
      });
    }

    if (path.startsWith("/api/")) {
      const settings = await env.DB.prepare("SELECT * FROM settings WHERE id = 1").first();
      if (!settings) {
        return jsonResponse({ error: "Database not initialized. Run schema.sql first." }, 500);
      }

      // Public Auth Config & Endpoints
      if (path === "/api/auth/config" && request.method === "GET") {
        return jsonResponse({
          google_client_id: settings.google_client_id || env.GOOGLE_CLIENT_ID || "",
          group_name: settings.group_name || "Pragati Ledger",
        });
      }

      if (path === "/api/auth/set-google-client-id" && request.method === "POST") {
        const { pin, client_id } = await request.json();
        if (pin !== settings.admin_pin) {
          return jsonResponse({ error: "Invalid Admin PIN" }, 401);
        }
        const cleanId = (client_id || "").trim();
        await env.DB.prepare("UPDATE settings SET google_client_id = ? WHERE id = 1")
          .bind(cleanId).run();
        return jsonResponse({ success: true, google_client_id: cleanId });
      }

      // Public Auth Endpoints
      // 1. Google OAuth Token Exchange / Sign-In (Only verified Google accounts can login)
      if (path === "/api/auth/google" && request.method === "POST") {
        try {
          const { credential } = await request.json();
          if (!credential) return jsonResponse({ error: "Google credential token required." }, 400);

          const payload = parseJwt(credential);
          if (!payload || !payload.email) {
            return jsonResponse({ error: "Invalid Google credential token." }, 400);
          }

          const email = payload.email.toLowerCase().trim();
          const name = payload.name || payload.email.split("@")[0];
          const avatarUrl = payload.picture || "";
          const googleSub = payload.sub || "";

          return await handleUserLogin(env.DB, settings, { email, name, avatarUrl, googleSub });
        } catch (err) {
          return jsonResponse({ error: "Google OAuth failed: " + err.message }, 500);
        }
      }

      // 2. Check Approval Status for Pending Google Users
      if (path === "/api/auth/check-status" && request.method === "POST") {
        const { email } = await request.json();
        if (!email) return jsonResponse({ error: "Email is required." }, 400);
        const cleanEmail = email.toLowerCase().trim();
        const member = await env.DB.prepare(
          "SELECT is_approved FROM members WHERE LOWER(email) = ? ORDER BY is_approved DESC, id ASC"
        ).bind(cleanEmail).first();
        return jsonResponse({
          approved: Boolean(member && member.is_approved === 1)
        });
      }

      // 3. Admin PIN / Password Login
      if (path === "/api/verify-pin" && request.method === "POST") {
        const { pin: inputPin } = await request.json();
        if (inputPin === settings.admin_pin) {
          const token = crypto.randomUUID();
          const expiresAt = new Date(Date.now() + 7 * 86400 * 1000).toISOString();
          await env.DB.prepare(`
            INSERT INTO sessions (token, user_type, member_id, email, name, expires_at)
            VALUES (?, 'ADMIN', NULL, ?, 'Club Administrator', ?)
          `).bind(token, settings.admin_email || "admin@pragati.local", expiresAt).run();

          return jsonResponse({ valid: true, token, role: "ADMIN" });
        }
        return jsonResponse({ valid: false, error: "Invalid Admin PIN / Password" }, 401);
      }

      // 4. Logout
      if (path === "/api/auth/logout" && request.method === "POST") {
        const token = getBearerToken(request);
        if (token) {
          await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
        }
        return jsonResponse({ success: true });
      }

      // Resolve Auth Context for Protected Endpoints
      const auth = await getAuthContext(request, env.DB, settings);
      if (!auth.authenticated) {
        return jsonResponse({ error: "Unauthorized: Please log in using Google OAuth or Admin PIN" }, 401);
      }

      // Check if Member is Approved
      if (auth.role === "MEMBER" && auth.member && auth.member.is_approved === 0) {
        return jsonResponse({
          error: "Access Pending Approval: Your account has not been approved by the Club Administrator.",
          approved: false,
          role: "MEMBER"
        }, 403);
      }

      try {
        // Member Self Portal: Get Own Savings, Loans & Statements (Read-Only)
        if (path === "/api/me" && request.method === "GET") {
          if (auth.role === "ADMIN") {
            return jsonResponse({ role: "ADMIN", user: auth.user });
          }
          const memberData = await getMemberPersonalData(env.DB, auth.member.id);
          return jsonResponse({ role: "MEMBER", ...memberData });
        }

        // Dashboard Data
        if (path === "/api/dashboard" && request.method === "GET") {
          const cycle = url.searchParams.get("cycle") || getCurrentCycle();
          const asOf = url.searchParams.get("as_of") || "";
          const dashData = await getDashboardData(env.DB, cycle, asOf);
          
          if (auth.role === "MEMBER") {
            const memberPersonal = await getMemberPersonalData(env.DB, auth.member.id, cycle, asOf);
            return jsonResponse({
              role: "MEMBER",
              cycle: dashData.cycle,
              cycleDate: dashData.cycleDate,
              meetingDateForCycle: dashData.meetingDateForCycle,
              settings: {
                group_name: dashData.settings.group_name,
                monthly_saving_amount: dashData.settings.monthly_saving_amount,
                max_loan_savings_pct: dashData.settings.max_loan_savings_pct,
                ledger_start_month: dashData.settings.ledger_start_month || "2027-01",
                razorpay_key_id: dashData.settings.razorpay_key_id || "",
              },
              activeRulesForCycle: dashData.activeRulesForCycle,
              summary: dashData.summary,
              myProfile: memberPersonal,
            });
          }

          return jsonResponse({ role: "ADMIN", ...dashData });
        }

        // Member Payment Request Submission (Only active when Razorpay / Online mode is configured; otherwise offline Admin-only)
        if (path === "/api/member/payment-request" && request.method === "POST") {
          if (auth.role === "MEMBER" && !(settings.razorpay_key_id || "").trim()) {
            return jsonResponse({
              error: "Offline Mode: Online payment is not configured. Only the Club Administrator can mark payment entries done."
            }, 403);
          }
          const body = await request.json();
          const mId = auth.role === "MEMBER" ? auth.member.id : Number(body.member_id || 0);
          if (!mId) return jsonResponse({ error: "Member ID is required." }, 400);

          const cycleMonth = (body.cycle_month || getCurrentCycle()).trim();
          const mode = (body.payment_mode || "PHONEPE").toUpperCase().trim();
          const refId = (body.reference_id || "").trim();
          const rzpOrderId = (body.razorpay_order_id || "").trim();
          const rzpPaymentId = (body.razorpay_payment_id || "").trim();
          const amount = Number(body.amount || 0);

          if (amount <= 0) return jsonResponse({ error: "Payment amount must be greater than 0." }, 400);
          if (mode !== "CASH" && !refId && !rzpPaymentId) {
            return jsonResponse({ error: "Please enter a PhonePe / UPI / Bank / Razorpay Reference ID." }, 400);
          }

          const ins = await env.DB.prepare(`
            INSERT INTO payment_requests (
              member_id, cycle_month, payment_mode, reference_id, razorpay_order_id, razorpay_payment_id,
              amount, saving_amount, loan_principal_amount, loan_interest_amount, late_penalty_amount, absence_fine_amount,
              notes, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_VERIFICATION')
          `).bind(
            mId,
            cycleMonth,
            mode,
            refId,
            rzpOrderId,
            rzpPaymentId,
            amount,
            Number(body.saving_amount || 0),
            Number(body.loan_principal_amount || 0),
            Number(body.loan_interest_amount || 0),
            Number(body.late_penalty_amount || 0),
            Number(body.absence_fine_amount || 0),
            (body.notes || "").trim()
          ).run();

          await logAudit(env.DB, auth, "PAYMENT_REQUEST_SUBMITTED", "PAYMENT_REQUEST", ins.meta.last_row_id, {
            member_id: mId,
            cycle_month: cycleMonth,
            payment_mode: mode,
            reference_id: refId || rzpPaymentId,
            amount
          });

          return jsonResponse({ success: true, request_id: ins.meta.last_row_id });
        }

        // Razorpay Order Creation (Requires RAZORPAY_KEY_SECRET + settings.razorpay_key_id)
        if (path === "/api/member/razorpay-order" && request.method === "POST") {
          const body = await request.json();
          const keyId = (settings.razorpay_key_id || "").trim();
          const keySecret = (env.RAZORPAY_KEY_SECRET || "").trim();
          if (!keyId || !keySecret) {
            return jsonResponse({
              error: "Razorpay Key ID / Secret not configured yet. Please pay via PhonePe / UPI / Cash and submit your Reference ID for Admin verification.",
              unconfigured: true
            }, 400);
          }

          const amountPaise = Math.round(Number(body.amount || 0) * 100);
          if (amountPaise < 100) return jsonResponse({ error: "Minimum Razorpay amount is ₹1." }, 400);

          const basicAuth = btoa(`${keyId}:${keySecret}`);
          const rzpRes = await fetch("https://api.razorpay.com/v1/orders", {
            method: "POST",
            headers: {
              "Authorization": `Basic ${basicAuth}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              amount: amountPaise,
              currency: "INR",
              receipt: `pragati_${auth.member ? auth.member.id : 0}_${Date.now()}`
            })
          });
          const rzpData = await rzpRes.json();
          if (!rzpRes.ok) {
            return jsonResponse({ error: rzpData.error?.description || "Razorpay order creation failed." }, 400);
          }
          return jsonResponse({ success: true, order_id: rzpData.id, amount: rzpData.amount, key_id: keyId });
        }

        // ====================================================================
        // STRICT ADMIN-ONLY PROTECTED ENDPOINTS
        // ====================================================================
        if (auth.role !== "ADMIN") {
          return jsonResponse({
            error: "Forbidden: You are logged in as a Member (Read-Only). Configuration changes, loan sanctions, prepayments, and member exits can only be performed by the Club Administrator."
          }, 403);
        }

        // Admin Approval Toggle for Members
        if (path === "/api/members/approve" && request.method === "POST") {
          const { member_id, is_approved } = await request.json();
          await env.DB.prepare("UPDATE members SET is_approved = ? WHERE id = ?")
            .bind(is_approved ? 1 : 0, member_id).run();

          if (is_approved) {
            const cycle = getCurrentCycle();
            await ensureMonthlyLedger(env.DB, cycle);
          }

          await logAudit(env.DB, auth, is_approved ? "MEMBER_APPROVED" : "MEMBER_REVOKED", "MEMBER", member_id, {
            member_id, is_approved: Boolean(is_approved)
          });

          return jsonResponse({ success: true, member_id, is_approved: Boolean(is_approved) });
        }

        // Delete / Reject Member or Access Request (Admin Only)
        if (path === "/api/members/delete" && request.method === "POST") {
          const { member_id } = await request.json();
          const activeLoan = await env.DB.prepare(
            "SELECT id FROM loans WHERE member_id = ? AND status = 'ACTIVE'"
          ).bind(member_id).first();
          if (activeLoan) {
            return jsonResponse({ error: "Cannot delete member with active loans. Please foreclose loan first." }, 400);
          }
          await env.DB.prepare("DELETE FROM monthly_ledger WHERE member_id = ?").bind(member_id).run();
          await env.DB.prepare("DELETE FROM sessions WHERE member_id = ?").bind(member_id).run();
          await env.DB.prepare("DELETE FROM members WHERE id = ?").bind(member_id).run();

          await logAudit(env.DB, auth, "MEMBER_DELETED", "MEMBER", member_id, { member_id });
          return jsonResponse({ success: true, member_id });
        }

        // Update Global Settings (Admin configurable)
        if (path === "/api/settings" && request.method === "POST") {
          const body = await request.json();
          await env.DB.prepare(`
            UPDATE settings SET 
              group_name = ?,
              monthly_saving_amount = ?,
              max_loan_savings_pct = ?,
              emi_loan_max = ?, 
              flex_loan_max = ?,
              opening_corpus_adjustment = ?,
              admin_pin = ?,
              admin_email = ?,
              google_client_id = ?,
              exit_profit_share_mode = ?,
              ledger_start_month = ?,
              razorpay_key_id = ?
            WHERE id = 1
          `).bind(
            body.group_name || "Pragati Ledger",
            Number(body.monthly_saving_amount || 1000),
            Number(body.max_loan_savings_pct || 200),
            Number(body.emi_loan_max || 200000),
            Number(body.flex_loan_max || 100000),
            Number(body.opening_corpus_adjustment || 0),
            body.admin_pin || settings.admin_pin,
            (body.admin_email || "").toLowerCase().trim(),
            body.google_client_id || "",
            body.exit_profit_share_mode || "EQUAL",
            body.ledger_start_month || settings.ledger_start_month || "2027-01",
            (body.razorpay_key_id !== undefined ? body.razorpay_key_id : (settings.razorpay_key_id || "")).trim()
          ).run();

          await logAudit(env.DB, auth, "SETTINGS_UPDATED", "SETTINGS", 1, {
            group_name: body.group_name || "Pragati Ledger",
            monthly_saving_amount: Number(body.monthly_saving_amount || 1000),
            max_loan_savings_pct: Number(body.max_loan_savings_pct || 200),
            emi_loan_max: Number(body.emi_loan_max || 200000),
            flex_loan_max: Number(body.flex_loan_max || 100000)
          });

          return jsonResponse({ success: true });
        }



        // Configure Future Monthly Meeting Day (Admin Only - Strictly Future Cycles)
        if (path === "/api/settings/meeting-day" && request.method === "POST") {
          const body = await request.json();
          const newDay = parseInt(body.meeting_day, 10);
          const effectiveFrom = (body.effective_from || "").trim();
          const currentCycle = getCurrentCycle();

          if (isNaN(newDay) || newDay < 1 || newDay > 28) {
            return jsonResponse({ error: "Meeting day must be between 1 and 28." }, 400);
          }
          if (!/^\d{4}-\d{2}$/.test(effectiveFrom) || effectiveFrom <= currentCycle) {
            return jsonResponse({
              error: `Meeting date can only be changed for future months (must be after ${currentCycle}).`
            }, 400);
          }

          const prevDay = Number(settings.meeting_day) || 15;
          await env.DB.prepare(`
            UPDATE settings
            SET prev_meeting_day = ?, meeting_day = ?, meeting_day_effective_from = ?
            WHERE id = 1
          `).bind(prevDay, newDay, effectiveFrom).run();

          await logAudit(env.DB, auth, "MEETING_DAY_UPDATED", "SETTINGS", 1, {
            previous_meeting_day: prevDay,
            new_meeting_day: newDay,
            effective_from: effectiveFrom
          });

          return jsonResponse({ success: true, meeting_day: newDay, effective_from: effectiveFrom });
        }

        // Simulation Actions for All Authorized Members (Admin Only)
        if (path === "/api/admin/simulate" && request.method === "POST") {
          const body = await request.json();
          const action = body.action;
          const cycle = body.cycle || getCurrentCycle();
          const asOf = body.as_of_date || new Date().toISOString().split("T")[0];
          const meetingDate = getMeetingDateForCycle(settings, cycle);

          await ensureMonthlyLedger(env.DB, cycle, asOf);

          if (action === "GENERATE_CYCLE") {
            await recalculatePendingCycle(env.DB, cycle, asOf);
            return jsonResponse({ success: true, message: `Cycle ${cycle} demands synced as of ${asOf}.` });
          }

          const rows = await env.DB.prepare(
            "SELECT * FROM monthly_ledger WHERE cycle_month = ?"
          ).bind(cycle).all();

          if (action === "PAY_ON_TIME") {
            let count = 0;
            for (const r of rows.results) {
              const principalDelta = Number(r.loan_principal_due || 0) - Number(r.loan_principal_paid || 0);
              if (principalDelta > 0) {
                const activeLoan = await env.DB.prepare(
                  "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE' AND loan_type = 'EMI' ORDER BY id ASC LIMIT 1"
                ).bind(r.member_id).first();
                if (activeLoan) {
                  const newOut = Math.max(0, activeLoan.outstanding_principal - principalDelta);
                  await env.DB.prepare(
                    "UPDATE loans SET outstanding_principal = ?, status = ? WHERE id = ?"
                  ).bind(newOut, newOut === 0 ? "CLOSED" : "ACTIVE", activeLoan.id).run();
                }
              }

              await env.DB.prepare(`
                UPDATE monthly_ledger
                SET attended = 1,
                    absence_fine_due = 0,
                    absence_fine_paid = 0,
                    late_penalty_due = 0,
                    late_penalty_paid = 0,
                    saving_paid = saving_due,
                    loan_principal_paid = loan_principal_due,
                    loan_interest_paid = loan_interest_due,
                    interest_late_applied = 0,
                    status = 'PAID',
                    paid_date = ?
                WHERE id = ?
              `).bind(meetingDate, r.id).run();
              count++;
            }
            await logAudit(env.DB, auth, "SIMULATE_PAY_ON_TIME", "LEDGER", null, { cycle, meetingDate, count });
            return jsonResponse({ success: true, message: `Simulated On-Time Payment (${meetingDate}) for ${count} authorized members (Savings + EMI + Interest).` });
          }

          if (action === "SIMULATE_LOAN_REPAYMENT") {
            const loanId = Number(body.loan_id);
            const repayAmt = Number(body.amount || 0);
            if (!loanId || repayAmt <= 0) {
              return jsonResponse({ error: "Please select an active loan and enter a valid repayment amount." }, 400);
            }
            const loan = await env.DB.prepare("SELECT * FROM loans WHERE id = ?").bind(loanId).first();
            if (!loan) return jsonResponse({ error: "Loan not found" }, 404);
            const actualRepay = Math.min(repayAmt, loan.outstanding_principal);
            const newOut = Math.max(0, loan.outstanding_principal - actualRepay);
            const newStatus = newOut === 0 ? "CLOSED" : "ACTIVE";

            await env.DB.prepare(
              "UPDATE loans SET outstanding_principal = ?, status = ? WHERE id = ?"
            ).bind(newOut, newStatus, loan.id).run();

            await env.DB.prepare(`
              INSERT INTO loan_payments (loan_id, member_id, payment_type, amount_principal, amount_interest, amount_penalty, total_paid, payment_date, notes)
              VALUES (?, ?, 'PREPAYMENT', ?, 0, 0, ?, ?, ?)
            `).bind(loan.id, loan.member_id, actualRepay, actualRepay, asOf, "Simulated Loan Repayment").run();

            await recalculatePendingCycle(env.DB, cycle, asOf);
            await logAudit(env.DB, auth, "SIMULATE_LOAN_REPAYMENT", "LOAN", loan.id, { amount: actualRepay, new_outstanding: newOut });
            return jsonResponse({ success: true, message: `Simulated ₹${actualRepay.toLocaleString("en-IN")} loan repayment. New outstanding: ₹${newOut.toLocaleString("en-IN")}.` });
          }

          if (action === "MARK_MISSED_AND_FINE") {
            let count = 0;
            for (const r of rows.results) {
              await env.DB.prepare(`
                UPDATE monthly_ledger
                SET saving_paid = 0,
                    loan_principal_paid = 0,
                    loan_interest_paid = 0,
                    late_penalty_paid = 0,
                    absence_fine_paid = 0,
                    interest_late_applied = 0,
                    status = 'PENDING',
                    paid_date = NULL
                WHERE id = ?
              `).bind(r.id).run();
              count++;
            }
            await recalculatePendingCycle(env.DB, cycle, asOf);
            await logAudit(env.DB, auth, "SIMULATE_MISSED_PAYMENT", "LEDGER", null, { cycle, as_of: asOf, count });
            return jsonResponse({ success: true, message: `Simulated Missed Payment & recalculated fines for ${count} members as of ${asOf}.` });
          }

          if (action === "CREATE_DUMMY_MEMBERS") {
            const count = Math.min(Math.max(1, Number(body.count || 12)), 20);
            const initSav = Math.max(0, Number(body.initial_savings || 10000));
            const withLoans = Boolean(body.with_loans);
            let created = 0;

            for (let i = 1; i <= count; i++) {
              const email = `dummy${i}@pragati.sim`;
              const existing = await env.DB.prepare("SELECT id FROM members WHERE LOWER(email) = ?").bind(email).first();
              let memId = existing ? existing.id : null;
              if (!memId) {
                const ins = await env.DB.prepare(
                  "INSERT INTO members (name, email, phone, historical_savings, active, is_approved) VALUES (?, ?, ?, ?, 1, 1)"
                ).bind(`Dummy Member ${i}`, email, `99000000${String(i).padStart(2, "0")}`, initSav).run();
                memId = ins.meta.last_row_id;
                created++;
              }
              if (withLoans && i <= 4) {
                const hasEmi = await env.DB.prepare("SELECT id FROM loans WHERE member_id = ? AND loan_type = 'EMI' AND status = 'ACTIVE'").bind(memId).first();
                if (!hasEmi && i <= 2) {
                  await env.DB.prepare(`
                    INSERT INTO loans (member_id, loan_type, principal_amount, outstanding_principal, interest_rate, tenure_months, emi_amount, start_date, status, use_dynamic_rate)
                    VALUES (?, 'EMI', 12000, 12000, 10, 12, 1055, ?, 'ACTIVE', 1)
                  `).bind(memId, `${cycle}-01`).run();
                }
                const hasFlex = await env.DB.prepare("SELECT id FROM loans WHERE member_id = ? AND loan_type = 'FLEX' AND status = 'ACTIVE'").bind(memId).first();
                if (!hasFlex && i >= 3) {
                  await env.DB.prepare(`
                    INSERT INTO loans (member_id, loan_type, principal_amount, outstanding_principal, interest_rate, tenure_months, emi_amount, start_date, status, use_dynamic_rate)
                    VALUES (?, 'FLEX', 10000, 10000, 1, 0, 0, ?, 'ACTIVE', 1)
                  `).bind(memId, `${cycle}-01`).run();
                }
              }
            }

            await ensureMonthlyLedger(env.DB, cycle, asOf);
            await recalculatePendingCycle(env.DB, cycle, asOf);
            await logAudit(env.DB, auth, "SIMULATE_DUMMY_MEMBERS", "MEMBER", null, { created, withLoans, initSav });
            return jsonResponse({ success: true, message: `Created/synced ${created} dummy member(s) for simulation (cycle ${cycle}).` });
          }

          if (action === "SIMULATE_ABSENCE") {
            const activeAbsenceFine = await getEffectiveRate(env.DB, "ABSENCE_FINE", `${cycle}-01`, 100);
            let marked = 0;
            for (let idx = 0; idx < rows.results.length; idx++) {
              // Mark every 3rd member (or at least 1st member) absent for simulation
              if (idx % 3 === 0) {
                const r = rows.results[idx];
                const totalDue = r.saving_due + r.loan_principal_due + r.loan_interest_due + r.late_penalty_due + activeAbsenceFine;
                const totalPaid = r.saving_paid + r.loan_principal_paid + r.loan_interest_paid + r.late_penalty_paid + r.absence_fine_paid;
                const st = totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING");
                await env.DB.prepare(`
                  UPDATE monthly_ledger SET attended = 0, absence_fine_due = ?, applied_absence_fine_rate = ?, status = ? WHERE id = ?
                `).bind(activeAbsenceFine, activeAbsenceFine, st, r.id).run();
                marked++;
              }
            }
            await logAudit(env.DB, auth, "SIMULATE_ABSENCE", "LEDGER", null, { cycle, marked, absence_fine: activeAbsenceFine });
            return jsonResponse({ success: true, message: `Simulated Absence (₹${activeAbsenceFine} A/F) for ${marked} member(s) in ${cycle}.` });
          }

          if (action === "SIMULATE_PAYMENT_REQUEST") {
            const firstRow = rows.results[0];
            if (!firstRow) return jsonResponse({ error: "No members in cycle to simulate payment request." }, 400);
            const savAmt = Math.max(0, (firstRow.saving_due || 0) - (firstRow.saving_paid || 0));
            const prinAmt = Math.max(0, (firstRow.loan_principal_due || 0) - (firstRow.loan_principal_paid || 0));
            const intAmt = Math.max(0, (firstRow.loan_interest_due || 0) - (firstRow.loan_interest_paid || 0));
            const penAmt = Math.max(0, (firstRow.late_penalty_due || 0) - (firstRow.late_penalty_paid || 0));
            const absAmt = Math.max(0, (firstRow.absence_fine_due || 0) - (firstRow.absence_fine_paid || 0));
            const totalAmt = savAmt + prinAmt + intAmt + penAmt + absAmt || 1000;
            const refId = `PP_SIM_${Date.now().toString().slice(-6)}`;

            await env.DB.prepare(`
              INSERT INTO payment_requests (
                member_id, cycle_month, payment_mode, reference_id, amount,
                saving_amount, loan_principal_amount, loan_interest_amount, late_penalty_amount, absence_fine_amount,
                notes, status
              ) VALUES (?, ?, 'PHONEPE', ?, ?, ?, ?, ?, ?, ?, 'Simulated PhonePe payment for Admin verification', 'PENDING_VERIFICATION')
            `).bind(firstRow.member_id, cycle, refId, totalAmt, savAmt, prinAmt, intAmt, penAmt, absAmt).run();

            return jsonResponse({ success: true, message: `Simulated PhonePe payment request (Ref: ${refId}, ₹${totalAmt}) awaiting Admin approval.` });
          }

          return jsonResponse({ error: "Unknown simulation action." }, 400);
        }

        // Admin Payment Verification & Approval (Cash / PhonePe / UPI / Razorpay)
        if (path === "/api/admin/payment-requests/review" && request.method === "POST") {
          const { request_id, action, review_notes } = await request.json();
          const pr = await env.DB.prepare("SELECT * FROM payment_requests WHERE id = ?").bind(request_id).first();
          if (!pr) return jsonResponse({ error: "Payment request not found." }, 404);
          if (pr.status !== "PENDING_VERIFICATION") {
            return jsonResponse({ error: `Request is already ${pr.status}.` }, 400);
          }

          const nowIso = new Date().toISOString();
          const reviewer = (auth.user && auth.user.email) || "admin@pragati.local";

          if (action === "REJECT") {
            await env.DB.prepare(`
              UPDATE payment_requests SET status = 'REJECTED', reviewed_by = ?, reviewed_at = ?, review_notes = ? WHERE id = ?
            `).bind(reviewer, nowIso, review_notes || "Rejected by Admin", pr.id).run();
            await logAudit(env.DB, auth, "PAYMENT_REQUEST_REJECTED", "PAYMENT_REQUEST", pr.id, {
              member_id: pr.member_id, cycle_month: pr.cycle_month, amount: pr.amount, reference_id: pr.reference_id, review_notes
            });
            return jsonResponse({ success: true, status: "REJECTED" });
          }

          if (action === "APPROVE") {
            await ensureMonthlyLedger(env.DB, pr.cycle_month);
            const row = await env.DB.prepare(
              "SELECT * FROM monthly_ledger WHERE cycle_month = ? AND member_id = ?"
            ).bind(pr.cycle_month, pr.member_id).first();

            if (row) {
              let addSav = Number(pr.saving_amount || 0);
              let addPrin = Number(pr.loan_principal_amount || 0);
              let addInt = Number(pr.loan_interest_amount || 0);
              let addPen = Number(pr.late_penalty_amount || 0);
              let addAbs = Number(pr.absence_fine_amount || 0);

              // If lump-sum amount was given without itemized split, allocate across dues automatically
              if (addSav + addPrin + addInt + addPen + addAbs === 0 && pr.amount > 0) {
                let rem = Number(pr.amount);
                const alloc = (due, paid) => {
                  const need = Math.max(0, due - paid);
                  const take = Math.min(rem, need);
                  rem -= take;
                  return take;
                };
                addSav = alloc(row.saving_due, row.saving_paid);
                addPrin = alloc(row.loan_principal_due, row.loan_principal_paid);
                addInt = alloc(row.loan_interest_due, row.loan_interest_paid);
                addPen = alloc(row.late_penalty_due, row.late_penalty_paid);
                addAbs = alloc(row.absence_fine_due, row.absence_fine_paid);
                if (rem > 0) addSav += rem;
              }

              const newSavPaid = Number(row.saving_paid || 0) + addSav;
              const newPrinPaid = Number(row.loan_principal_paid || 0) + addPrin;
              const newIntPaid = Number(row.loan_interest_paid || 0) + addInt;
              const newPenPaid = Number(row.late_penalty_paid || 0) + addPen;
              const newAbsPaid = Number(row.absence_fine_paid || 0) + addAbs;

              const totalDue = row.saving_due + row.loan_principal_due + row.loan_interest_due + row.late_penalty_due + row.absence_fine_due;
              const totalPaid = newSavPaid + newPrinPaid + newIntPaid + newPenPaid + newAbsPaid;
              const newStatus = totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING");

              if (addPrin > 0) {
                const activeLoan = await env.DB.prepare(
                  "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE' ORDER BY id ASC LIMIT 1"
                ).bind(pr.member_id).first();
                if (activeLoan) {
                  const newOut = Math.max(0, activeLoan.outstanding_principal - addPrin);
                  await env.DB.prepare("UPDATE loans SET outstanding_principal = ?, status = ? WHERE id = ?")
                    .bind(newOut, newOut === 0 ? "CLOSED" : "ACTIVE", activeLoan.id).run();
                }
              }

              await env.DB.prepare(`
                UPDATE monthly_ledger
                SET saving_paid = ?, loan_principal_paid = ?, loan_interest_paid = ?,
                    late_penalty_paid = ?, absence_fine_paid = ?, status = ?, paid_date = ?
                WHERE id = ?
              `).bind(
                newSavPaid, newPrinPaid, newIntPaid, newPenPaid, newAbsPaid, newStatus,
                newStatus === "PAID" ? nowIso.split("T")[0] : row.paid_date,
                row.id
              ).run();
            }

            await env.DB.prepare(`
              UPDATE payment_requests SET status = 'APPROVED', reviewed_by = ?, reviewed_at = ?, review_notes = ? WHERE id = ?
            `).bind(reviewer, nowIso, review_notes || "Verified & Approved by Admin", pr.id).run();

            await logAudit(env.DB, auth, "PAYMENT_REQUEST_APPROVED", "PAYMENT_REQUEST", pr.id, {
              member_id: pr.member_id, cycle_month: pr.cycle_month, payment_mode: pr.payment_mode,
              reference_id: pr.reference_id || pr.razorpay_payment_id, amount: pr.amount
            });

            return jsonResponse({ success: true, status: "APPROVED" });
          }

          return jsonResponse({ error: "Invalid action." }, 400);
        }

        // Danger Zone: Clear All Data with Double Verification (Admin Only)
        if (path === "/api/admin/clear-all-data" && request.method === "POST") {
          const { confirm_phrase, admin_password, include_members } = await request.json();
          if (confirm_phrase !== "CLEAR ALL DATA") {
            return jsonResponse({ error: "Confirmation phrase mismatch. Please type CLEAR ALL DATA exactly." }, 400);
          }
          if (!admin_password || admin_password !== settings.admin_pin) {
            return jsonResponse({ error: "Invalid Admin Password. Clear operation aborted." }, 401);
          }

          await env.DB.prepare("DELETE FROM monthly_ledger").run();
          await env.DB.prepare("DELETE FROM loan_payments").run();
          await env.DB.prepare("DELETE FROM loans").run();
          await env.DB.prepare("DELETE FROM member_exits").run();
          await env.DB.prepare("DELETE FROM payment_requests").run();
          await env.DB.prepare("DELETE FROM audit_logs").run();
          await env.DB.prepare("UPDATE members SET historical_savings = 0").run();

          if (include_members) {
            const admEmail = (settings.admin_email || "").toLowerCase().trim();
            if (admEmail) {
              await env.DB.prepare("DELETE FROM members WHERE LOWER(email) != ?").bind(admEmail).run();
            } else {
              await env.DB.prepare("DELETE FROM members").run();
            }
          }

          await logAudit(env.DB, auth, "ALL_DATA_CLEARED", "SYSTEM", null, {
            include_members: Boolean(include_members),
            cleared_at: new Date().toISOString()
          });

          return jsonResponse({ success: true });
        }

        // Download Historical Data CSV Template (Pre-populated with existing members & active loans)
        if (path === "/api/historical/template" && request.method === "GET") {
          const members = await env.DB.prepare("SELECT * FROM members WHERE active = 1 ORDER BY name ASC").all();
          const loans = await env.DB.prepare("SELECT * FROM loans WHERE status = 'ACTIVE'").all();
          const header = [
            "member_name", "email", "phone", "historical_savings",
            "emi_loan_original", "emi_loan_outstanding", "emi_monthly_installment", "emi_rate_pa", "emi_tenure_months", "emi_start_date",
            "flex_loan_original", "flex_loan_outstanding", "flex_rate_pm", "flex_start_date",
            "opening_pending_savings", "opening_pending_penalty", "opening_absence_fine", "notes"
          ].join(",");

          const csvEsc = (v) => {
            const s = String(v === null || v === undefined ? "" : v);
            return (s.includes(",") || s.includes('"') || s.includes("\n")) ? `"${s.replace(/"/g, '""')}"` : s;
          };

          let rows = [];
          if (members.results.length > 0) {
            for (const m of members.results) {
              const emi = loans.results.find(l => l.member_id === m.id && l.loan_type === "EMI");
              const flex = loans.results.find(l => l.member_id === m.id && l.loan_type === "FLEX");
              rows.push([
                m.name, m.email, m.phone || "", m.historical_savings || 0,
                emi ? emi.principal_amount : 0, emi ? emi.outstanding_principal : 0, emi ? emi.emi_amount : 0, emi ? emi.interest_rate : 10, emi ? emi.tenure_months : 12, emi ? emi.start_date : "2026-12-15",
                flex ? flex.principal_amount : 0, flex ? flex.outstanding_principal : 0, flex ? flex.interest_rate : 1, flex ? flex.start_date : "2026-12-15",
                0, 0, 0, "Historical baseline as of Dec 2026"
              ].map(csvEsc).join(","));
            }
          } else {
            const sampleNames = [
              "Devaraj", "Lokesh", "Mahesh N", "Ramakrishna",
              "Satish", "Nitish", "Santhosha", "Shivakumar",
              "Shivaraju", "Somegowda", "Sunilkumar", "Vinod Kumar"
            ];
            for (const name of sampleNames) {
              const slug = name.toLowerCase().replace(/[^a-z0-9]/g, "");
              rows.push([
                name, `${slug}@gmail.com`, "", 0,
                0, 0, 0, 10, 12, "2026-12-15",
                0, 0, 1, "2026-12-15",
                0, 0, 0, "Historical baseline as of Dec 2026"
              ].map(csvEsc).join(","));
            }
          }

          const csvContent = [header, ...rows].join("\r\n");
          return new Response(csvContent, {
            headers: {
              "Content-Type": "text/csv;charset=UTF-8",
              "Content-Disposition": 'attachment; filename="pragati_historical_template.csv"'
            }
          });
        }

        // Import Historical Data (Members, Savings, Active EMI & 1% Flex Loans, Opening Pending Dues)
        if (path === "/api/historical/import" && request.method === "POST") {
          const body = await request.json();
          const rows = Array.isArray(body.rows) ? body.rows : [];
          if (rows.length === 0) return jsonResponse({ error: "No historical rows provided." }, 400);

          const startMonth = (body.ledger_start_month || settings.ledger_start_month || "2027-01").trim();
          const openingCashAdj = body.opening_cash_adjustment !== undefined ? Number(body.opening_cash_adjustment) : Number(settings.opening_corpus_adjustment || 0);
          const replaceExistingLoans = Boolean(body.replace_existing_loans);

          await env.DB.prepare(
            "UPDATE settings SET ledger_start_month = ?, opening_corpus_adjustment = ? WHERE id = 1"
          ).bind(startMonth, openingCashAdj).run();

          if (replaceExistingLoans) {
            await env.DB.prepare("DELETE FROM loan_payments").run();
            await env.DB.prepare("DELETE FROM loans").run();
          }

          let importedCount = 0;
          let loansImported = 0;

          for (const r of rows) {
            const name = (r.member_name || "").trim();
            if (!name) continue;
            const email = (r.email || `${name.toLowerCase().replace(/[^a-z0-9]/g, "")}@pragati.local`).toLowerCase().trim();
            const phone = (r.phone || "").trim();
            const histSav = Math.max(0, Number(r.historical_savings || 0));

            let member = await env.DB.prepare(
              "SELECT * FROM members WHERE LOWER(email) = ? OR LOWER(name) = ? ORDER BY id ASC LIMIT 1"
            ).bind(email, name.toLowerCase()).first();

            if (member) {
              await env.DB.prepare(
                "UPDATE members SET name = ?, email = ?, phone = ?, historical_savings = ?, active = 1, is_approved = 1 WHERE id = ?"
              ).bind(name, email, phone || member.phone, histSav, member.id).run();
            } else {
              const ins = await env.DB.prepare(
                "INSERT INTO members (name, email, phone, historical_savings, active, is_approved) VALUES (?, ?, ?, ?, 1, 1)"
              ).bind(name, email, phone, histSav).run();
              member = { id: ins.meta.last_row_id };
            }

            // Upsert Active EMI Loan if outstanding > 0
            const emiOut = Math.max(0, Number(r.emi_loan_outstanding || 0));
            const emiOrig = Math.max(emiOut, Number(r.emi_loan_original || 0));
            if (emiOut > 0) {
              const emiRate = Number(r.emi_rate_pa || 10);
              const emiTenure = Math.max(1, Number(r.emi_tenure_months || 12));
              const emiStart = r.emi_start_date || "2026-12-15";
              let emiAmt = Number(r.emi_monthly_installment || 0);
              if (emiAmt <= 0) {
                const mr = (emiRate / 12) / 100;
                emiAmt = mr === 0 ? Math.round(emiOrig / emiTenure) : Math.round((emiOrig * mr * Math.pow(1 + mr, emiTenure)) / (Math.pow(1 + mr, emiTenure) - 1));
              }
              const existingEmi = await env.DB.prepare(
                "SELECT id FROM loans WHERE member_id = ? AND loan_type = 'EMI' AND status = 'ACTIVE'"
              ).bind(member.id).first();
              if (existingEmi) {
                await env.DB.prepare(`
                  UPDATE loans SET principal_amount = ?, outstanding_principal = ?, emi_amount = ?, interest_rate = ?, tenure_months = ?, start_date = ?
                  WHERE id = ?
                `).bind(emiOrig, emiOut, emiAmt, emiRate, emiTenure, emiStart, existingEmi.id).run();
              } else {
                await env.DB.prepare(`
                  INSERT INTO loans (member_id, loan_type, principal_amount, outstanding_principal, interest_rate, tenure_months, emi_amount, start_date, status, use_dynamic_rate)
                  VALUES (?, 'EMI', ?, ?, ?, ?, ?, ?, 'ACTIVE', 1)
                `).bind(member.id, emiOrig, emiOut, emiRate, emiTenure, emiAmt, emiStart).run();
              }
              loansImported++;
            }

            // Upsert Active 1% Flex Loan if outstanding > 0
            const flexOut = Math.max(0, Number(r.flex_loan_outstanding || 0));
            const flexOrig = Math.max(flexOut, Number(r.flex_loan_original || 0));
            if (flexOut > 0) {
              const flexRate = Number(r.flex_rate_pm || 1);
              const flexStart = r.flex_start_date || "2026-12-15";
              const existingFlex = await env.DB.prepare(
                "SELECT id FROM loans WHERE member_id = ? AND loan_type = 'FLEX' AND status = 'ACTIVE'"
              ).bind(member.id).first();
              if (existingFlex) {
                await env.DB.prepare(`
                  UPDATE loans SET principal_amount = ?, outstanding_principal = ?, interest_rate = ?, start_date = ?
                  WHERE id = ?
                `).bind(flexOrig, flexOut, flexRate, flexStart, existingFlex.id).run();
              } else {
                await env.DB.prepare(`
                  INSERT INTO loans (member_id, loan_type, principal_amount, outstanding_principal, interest_rate, tenure_months, emi_amount, start_date, status, use_dynamic_rate)
                  VALUES (?, 'FLEX', ?, ?, ?, 0, 0, ?, 'ACTIVE', 1)
                `).bind(member.id, flexOrig, flexOut, flexRate, flexStart).run();
              }
              loansImported++;
            }

            // Opening Pending Savings / Penalty / Absence Fine carried into startMonth
            const openSav = Math.max(0, Number(r.opening_pending_savings || 0));
            const openPen = Math.max(0, Number(r.opening_pending_penalty || 0));
            const openAbs = Math.max(0, Number(r.opening_absence_fine || 0));
            if (openSav > 0 || openPen > 0 || openAbs > 0) {
              await ensureMonthlyLedger(env.DB, startMonth);
              const lRow = await env.DB.prepare(
                "SELECT * FROM monthly_ledger WHERE cycle_month = ? AND member_id = ?"
              ).bind(startMonth, member.id).first();
              if (lRow) {
                const cfgSav = Number(settings.monthly_saving_amount || 1000);
                await env.DB.prepare(`
                  UPDATE monthly_ledger
                  SET saving_due = ?, late_penalty_due = ?, absence_fine_due = ?, attended = ?, interest_late_applied = ?
                  WHERE id = ?
                `).bind(
                  cfgSav + openSav,
                  openPen,
                  openAbs,
                  openAbs > 0 ? 0 : 1,
                  openPen > 0 ? 1 : 0,
                  lRow.id
                ).run();
              }
            }

            importedCount++;
          }

          await ensureMonthlyLedger(env.DB, startMonth);
          await recalculatePendingCycle(env.DB, startMonth);

          await logAudit(env.DB, auth, "HISTORICAL_IMPORTED", "SYSTEM", null, {
            members_imported: importedCount,
            loans_imported: loansImported,
            ledger_start_month: startMonth,
            opening_cash_adjustment: openingCashAdj
          });

          return jsonResponse({
            success: true,
            members_imported: importedCount,
            loans_imported: loansImported,
            ledger_start_month: startMonth
          });
        }

        // Batch Import Month-by-Month Historical Ledger (e.g. 2015-09 to 2026-12)
        if (path === "/api/historical/import-monthly" && request.method === "POST") {
          const body = await request.json();
          const rows = Array.isArray(body.rows) ? body.rows : [];
          if (rows.length === 0) return jsonResponse({ error: "No monthly history rows provided." }, 400);

          const startMonth = settings.ledger_start_month || "2027-01";
          if (body.clear_pre_start_ledger) {
            await env.DB.prepare("DELETE FROM monthly_ledger WHERE cycle_month < ?").bind(startMonth).run();
          }

          // Cache/resolve all members by email/name
          const existingMembers = await env.DB.prepare("SELECT * FROM members").all();
          const memberMapByEmail = {};
          const memberMapByName = {};
          for (const m of existingMembers.results) {
            if (m.email) memberMapByEmail[m.email.toLowerCase().trim()] = m.id;
            if (m.name) memberMapByName[m.name.toLowerCase().trim()] = m.id;
          }

          const touchedMemberIds = new Set();
          const stmts = [];

          for (const r of rows) {
            const cycle = (r.cycle_month || "").trim();
            const name = (r.member_name || "").trim();
            if (!/^\d{4}-\d{2}$/.test(cycle) || !name) continue;

            const email = (r.email || `${name.toLowerCase().replace(/[^a-z0-9]/g, "")}@pragati.local`).toLowerCase().trim();
            let memberId = memberMapByEmail[email] || memberMapByName[name.toLowerCase()];

            if (!memberId) {
              const ins = await env.DB.prepare(
                "INSERT INTO members (name, email, phone, historical_savings, active, is_approved) VALUES (?, ?, '', 0, 1, 1)"
              ).bind(name, email).run();
              memberId = ins.meta.last_row_id;
              memberMapByEmail[email] = memberId;
              memberMapByName[name.toLowerCase()] = memberId;
            }
            touchedMemberIds.add(memberId);

            const savDue = Number(r.saving_due !== undefined ? r.saving_due : (r.saving_paid || 1000));
            const savPaid = Number(r.saving_paid || 0);
            const prinDue = Number(r.loan_principal_due !== undefined ? r.loan_principal_due : (r.loan_principal_paid || 0));
            const prinPaid = Number(r.loan_principal_paid || 0);
            const intDue = Number(r.loan_interest_due !== undefined ? r.loan_interest_due : (r.loan_interest_paid || 0));
            const intPaid = Number(r.loan_interest_paid || 0);
            const penDue = Number(r.late_penalty_due !== undefined ? r.late_penalty_due : (r.late_penalty_paid || 0));
            const penPaid = Number(r.late_penalty_paid || 0);
            const absDue = Number(r.absence_fine_due !== undefined ? r.absence_fine_due : (r.absence_fine_paid || 0));
            const absPaid = Number(r.absence_fine_paid || 0);
            const attended = r.attended !== undefined ? (Number(r.attended) ? 1 : 0) : (absDue > 0 ? 0 : 1);

            const totalDue = savDue + prinDue + intDue + penDue + absDue;
            const totalPaid = savPaid + prinPaid + intPaid + penPaid + absPaid;
            const status = r.status || (totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING"));
            const paidDate = r.paid_date || (status === "PAID" ? `${cycle}-15` : null);

            stmts.push(
              env.DB.prepare("DELETE FROM monthly_ledger WHERE cycle_month = ? AND member_id = ?").bind(cycle, memberId),
              env.DB.prepare(`
                INSERT INTO monthly_ledger (
                  cycle_month, member_id, attended, saving_due, saving_paid,
                  loan_principal_due, loan_principal_paid, loan_interest_due, loan_interest_paid,
                  late_penalty_due, late_penalty_paid, absence_fine_due, absence_fine_paid,
                  status, paid_date
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              `).bind(
                cycle, memberId, attended, savDue, savPaid,
                prinDue, prinPaid, intDue, intPaid,
                penDue, penPaid, absDue, absPaid,
                status, paidDate
              )
            );
          }

          // Execute in chunks of 50 statements for fast D1 batching
          for (let i = 0; i < stmts.length; i += 50) {
            await env.DB.batch(stmts.slice(i, i + 50));
          }

          if (body.zero_historical_savings) {
            for (const mId of touchedMemberIds) {
              await env.DB.prepare("UPDATE members SET historical_savings = 0 WHERE id = ?").bind(mId).run();
            }
          }

          await logAudit(env.DB, auth, "HISTORICAL_MONTHLY_IMPORTED", "LEDGER", null, {
            rows_imported: stmts.length / 2,
            members_count: touchedMemberIds.size
          });

          return jsonResponse({
            success: true,
            rows_imported: stmts.length / 2,
            members_count: touchedMemberIds.size
          });
        }

        // Seed 12 Default Members if empty
        if (path === "/api/members/seed-12" && request.method === "POST") {
          const countRow = await env.DB.prepare("SELECT COUNT(*) as count FROM members").first();
          if (countRow && countRow.count > 0) {
            return jsonResponse({ error: "Members already exist. You can edit existing members directly." }, 400);
          }
          const defaultMembers = [
            "Member 1", "Member 2", "Member 3", "Member 4",
            "Member 5", "Member 6", "Member 7", "Member 8",
            "Member 9", "Member 10", "Member 11", "Member 12"
          ];
          for (let i = 0; i < defaultMembers.length; i++) {
            await env.DB.prepare(`
              INSERT INTO members (name, email, phone, historical_savings, active, is_approved)
              VALUES (?, ?, ?, ?, 1, 1)
            `).bind(
              defaultMembers[i],
              `member${i + 1}@example.com`,
              `98765432${String(10 + i).slice(-2)}`,
              0
            ).run();
          }
          const cycle = getCurrentCycle();
          await ensureMonthlyLedger(env.DB, cycle);

          await logAudit(env.DB, auth, "MEMBERS_SEEDED", "MEMBER", null, { count: 12 });

          return jsonResponse({ success: true, count: 12 });
        }

        // Add or Update Effective-Dated Rate / Penalty Rule
        if (path === "/api/rates" && request.method === "POST") {
          const { id, rule_type, rate_value, effective_from, effective_to, notes, apply_to_existing_loans } = await request.json();
          if (!rule_type || rate_value === undefined || !effective_from) {
            return jsonResponse({ error: "Rule type, value, and effective start date are required." }, 400);
          }
          const endVal = effective_to && effective_to.trim() !== "" ? effective_to.trim() : null;
          if (endVal && endVal < effective_from) {
            return jsonResponse({ error: "End date cannot be earlier than Effective From date." }, 400);
          }

          const existing = await env.DB.prepare(
            "SELECT * FROM rate_schedules WHERE rule_type = ? AND id != ?"
          ).bind(rule_type, id || -1).all();

          for (const r of existing.results) {
            const rEnd = r.effective_to || "9999-12-31";
            const newEnd = endVal || "9999-12-31";
            if (effective_from <= rEnd && newEnd >= r.effective_from) {
              return jsonResponse({
                error: `Date range overlaps with existing ${rule_type} rule (${r.effective_from} to ${r.effective_to || 'Open-Ended'}). Please close/edit the previous rule's End Date first.`
              }, 400);
            }
          }

          if (id) {
            await env.DB.prepare(`
              UPDATE rate_schedules 
              SET rule_type = ?, rate_value = ?, effective_from = ?, effective_to = ?, notes = ?
              WHERE id = ?
            `).bind(rule_type, Number(rate_value), effective_from, endVal, notes || "", id).run();
          } else {
            await env.DB.prepare(`
              INSERT INTO rate_schedules (rule_type, rate_value, effective_from, effective_to, notes)
              VALUES (?, ?, ?, ?, ?)
            `).bind(rule_type, Number(rate_value), effective_from, endVal, notes || "").run();
          }

          const targetLoanType = rule_type === "EMI_RATE_PA" ? "EMI" : (rule_type === "FLEX_RATE_PM" ? "FLEX" : null);
          if (targetLoanType) {
            if (apply_to_existing_loans) {
              const activeLoans = await env.DB.prepare(
                "SELECT * FROM loans WHERE loan_type = ? AND status = 'ACTIVE'"
              ).bind(targetLoanType).all();

              const numRate = Number(rate_value);
              for (const l of activeLoans.results) {
                let newEmi = l.emi_amount;
                if (targetLoanType === "EMI" && l.tenure_months > 0) {
                  const r = (numRate / 12) / 100;
                  const n = l.tenure_months;
                  newEmi = r === 0
                    ? Math.round(l.outstanding_principal / n)
                    : Math.round((l.outstanding_principal * r * Math.pow(1 + r, n)) / (Math.pow(1 + r, n) - 1));
                }
                await env.DB.prepare(`
                  UPDATE loans 
                  SET interest_rate = ?, emi_amount = ?, use_dynamic_rate = 1
                  WHERE id = ?
                `).bind(numRate, newEmi, l.id).run();
              }
            } else {
              await env.DB.prepare(`
                UPDATE loans SET use_dynamic_rate = 0 WHERE loan_type = ? AND status = 'ACTIVE'
              `).bind(targetLoanType).run();
            }
          }

          const cycle = getCurrentCycle();
          await recalculatePendingCycle(env.DB, cycle);

          await logAudit(env.DB, auth, id ? "RATE_UPDATED" : "RATE_CREATED", "RATE_SCHEDULE", id || null, {
            rule_type,
            rate_value: Number(rate_value),
            effective_from,
            effective_to: endVal,
            apply_to_existing_loans: Boolean(apply_to_existing_loans)
          });

          return jsonResponse({ success: true });
        }



        if (path === "/api/rates/delete" && request.method === "POST") {
          const { id } = await request.json();
          await env.DB.prepare("DELETE FROM rate_schedules WHERE id = ?").bind(id).run();

          await logAudit(env.DB, auth, "RATE_DELETED", "RATE_SCHEDULE", id, { id });

          return jsonResponse({ success: true });
        }



        if (path === "/api/ledger/recalculate" && request.method === "POST") {
          const { cycle } = await request.json();
          await recalculatePendingCycle(env.DB, cycle);

          await logAudit(env.DB, auth, "LEDGER_RECALCULATED", "LEDGER", null, { cycle });

          return jsonResponse({ success: true });
        }



        // Members CRUD (Admin Only)
        // Supports pre-adding members with Gmail or approving pending users
        if (path === "/api/members" && request.method === "POST") {
          const { id, name, email, phone, historical_savings, is_approved } = await request.json();
          const cleanEmail = (email || "").toLowerCase().trim();
          if (!name || !cleanEmail) {
            return jsonResponse({ error: "Member name and Google email are required." }, 400);
          }

          let targetId = id ? Number(id) : null;
          if (!targetId) {
            const existing = await env.DB.prepare(
              "SELECT id FROM members WHERE LOWER(email) = ?"
            ).bind(cleanEmail).first();
            if (existing) {
              targetId = existing.id;
            }
          }

          if (targetId) {
            await env.DB.prepare(`
              UPDATE members 
              SET name = ?, email = ?, phone = ?, historical_savings = ?, active = 1, is_approved = 1
              WHERE id = ?
            `).bind(name, cleanEmail, phone || "", Number(historical_savings || 0), targetId).run();

            // Clean up any stray duplicate rows with the same email
            await env.DB.prepare("DELETE FROM members WHERE LOWER(email) = ? AND id != ?")
              .bind(cleanEmail, targetId).run();
          } else {
            await env.DB.prepare(`
              INSERT INTO members (name, email, phone, historical_savings, active, is_approved)
              VALUES (?, ?, ?, ?, 1, 1)
            `).bind(name, cleanEmail, phone || "", Number(historical_savings || 0)).run();
          }

          const cycle = getCurrentCycle();
          await ensureMonthlyLedger(env.DB, cycle);

          await logAudit(env.DB, auth, targetId ? "MEMBER_UPDATED" : "MEMBER_CREATED", "MEMBER", targetId || null, {
            name, email: cleanEmail, phone: phone || "", historical_savings: Number(historical_savings || 0)
          });

          return jsonResponse({ success: true, email: cleanEmail });
        }

        // Issue New Loan (Admin Only)
        if (path === "/api/loans" && request.method === "POST") {
          const { member_id, loan_type, principal_amount, interest_rate, tenure_months, start_date, use_dynamic_rate } = await request.json();
          const cfg = await env.DB.prepare("SELECT * FROM settings WHERE id = 1").first();
          const loanDate = start_date || new Date().toISOString().split("T")[0];
          const prin = Number(principal_amount);

          if (!prin || prin <= 0) {
            return jsonResponse({ error: "Please enter a valid loan principal amount." }, 400);
          }

          const dashData = await getDashboardData(env.DB, getCurrentCycle());
          if (prin > dashData.summary.cashInHand) {
            return jsonResponse({
              error: `Insufficient group funds! Requested loan is ₹${prin.toLocaleString("en-IN")}, but available cash in hand is only ₹${dashData.summary.cashInHand.toLocaleString("en-IN")}.`
            }, 400);
          }

          const existingLoan = await env.DB.prepare(
            "SELECT id, outstanding_principal FROM loans WHERE member_id = ? AND loan_type = ? AND status = 'ACTIVE'"
          ).bind(member_id, loan_type).first();

          if (existingLoan) {
            return jsonResponse({
              error: `Member already has an active ${loan_type === 'EMI' ? 'Term EMI' : 'Flex'} loan (#${existingLoan.id}, Outstanding: ₹${existingLoan.outstanding_principal.toLocaleString("en-IN")}). Members cannot avail more than one loan in each category.`
            }, 400);
          }

          const memberSavingsRow = await env.DB.prepare(`
            SELECT m.historical_savings + COALESCE(SUM(ml.saving_paid), 0) as total_savings, m.name
            FROM members m
            LEFT JOIN monthly_ledger ml ON m.id = ml.member_id
            WHERE m.id = ?
            GROUP BY m.id
          `).bind(member_id).first();

          const totalSavings = memberSavingsRow ? Number(memberSavingsRow.total_savings) : 0;
          const maxMultiplierPct = cfg.max_loan_savings_pct || 200;
          const maxAllowedBySavings = Math.floor(totalSavings * (maxMultiplierPct / 100));

          if (prin > maxAllowedBySavings) {
            return jsonResponse({
              error: `Loan amount (₹${prin.toLocaleString("en-IN")}) exceeds ${maxMultiplierPct}% of ${memberSavingsRow?.name || 'member'}'s total savings. Member's total savings: ₹${totalSavings.toLocaleString("en-IN")}. Max loan allowed is ₹${maxAllowedBySavings.toLocaleString("en-IN")}.`
            }, 400);
          }

          if (loan_type === "EMI" && prin > cfg.emi_loan_max) {
            return jsonResponse({ error: `Max EMI loan allowed in group settings is ₹${cfg.emi_loan_max.toLocaleString("en-IN")}` }, 400);
          }
          if (loan_type === "FLEX" && prin > cfg.flex_loan_max) {
            return jsonResponse({ error: `Max Flex loan allowed in group settings is ₹${cfg.flex_loan_max.toLocaleString("en-IN")}` }, 400);
          }

          const ruleType = loan_type === "EMI" ? "EMI_RATE_PA" : "FLEX_RATE_PM";
          const scheduledRate = await getEffectiveRate(env.DB, ruleType, loanDate, loan_type === "EMI" ? 10.0 : 1.0);
          const finalRate = scheduledRate; // Auto-populated and locked to configured rate schedule

          let emi = 0;
          if (loan_type === "EMI") {
            const r = (finalRate / 12) / 100;
            const n = parseInt(tenure_months, 10) || 12;
            emi = r === 0
              ? Math.round(prin / n)
              : Math.round((prin * r * Math.pow(1 + r, n)) / (Math.pow(1 + r, n) - 1));
          }

          const result = await env.DB.prepare(`
            INSERT INTO loans (member_id, loan_type, principal_amount, outstanding_principal, interest_rate, use_dynamic_rate, tenure_months, emi_amount, start_date, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
          `).bind(
            member_id,
            loan_type,
            prin,
            prin,
            finalRate,
            use_dynamic_rate ? 1 : 0,
            Number(tenure_months || 0),
            emi,
            loanDate
          ).run();

          const newLoanId = result.meta?.last_row_id;
          await logAudit(env.DB, auth, "LOAN_DISBURSED", "LOAN", newLoanId, {
            member_id,
            member_name: memberSavingsRow?.name || `Member #${member_id}`,
            loan_type,
            principal_amount: prin,
            interest_rate: finalRate,
            tenure_months: Number(tenure_months || 0),
            emi_amount: emi,
            start_date: loanDate
          });

          const cycle = loanDate.slice(0, 7);
          await ensureMonthlyLedger(env.DB, cycle);
          await recalculatePendingCycle(env.DB, cycle);

          return jsonResponse({ success: true, emi, applied_rate: finalRate, loan_id: newLoanId });
        }

        // Partial Prepayment on Loan (Admin Only)
        if (path === "/api/loans/prepay" && request.method === "POST") {
          const { loan_id, payment_amount, payment_date, emi_adjustment_mode, notes } = await request.json();
          const pAmount = Number(payment_amount);
          const pDate = payment_date || new Date().toISOString().split("T")[0];

          const loan = await env.DB.prepare("SELECT * FROM loans WHERE id = ?").bind(loan_id).first();
          if (!loan || loan.status !== "ACTIVE") {
            return jsonResponse({ error: "Active loan not found" }, 400);
          }

          if (pAmount <= 0 || pAmount > loan.outstanding_principal) {
            return jsonResponse({
              error: `Prepayment amount must be between ₹1 and current outstanding ₹${loan.outstanding_principal.toLocaleString("en-IN")}.`
            }, 400);
          }

          const newOutstanding = loan.outstanding_principal - pAmount;
          let newStatus = loan.status;
          let newEmi = loan.emi_amount;
          let newTenure = loan.tenure_months;

          if (newOutstanding === 0) {
            newStatus = "CLOSED";
            newEmi = 0;
          } else if (loan.loan_type === "EMI") {
            const monthlyRate = (loan.interest_rate / 12) / 100;
            if (emi_adjustment_mode === "REDUCE_EMI" && loan.tenure_months > 0) {
              newEmi = monthlyRate === 0
                ? Math.round(newOutstanding / loan.tenure_months)
                : Math.round((newOutstanding * monthlyRate * Math.pow(1 + monthlyRate, loan.tenure_months)) / (Math.pow(1 + monthlyRate, loan.tenure_months) - 1));
            } else {
              if (loan.emi_amount > newOutstanding * monthlyRate) {
                newTenure = Math.ceil(Math.log(loan.emi_amount / (loan.emi_amount - newOutstanding * monthlyRate)) / Math.log(1 + monthlyRate));
              }
            }
          }

          await env.DB.prepare(`
            UPDATE loans 
            SET outstanding_principal = ?, status = ?, emi_amount = ?, tenure_months = ?
            WHERE id = ?
          `).bind(newOutstanding, newStatus, newEmi, newTenure, loan.id).run();

          await env.DB.prepare(`
            INSERT INTO loan_payments (loan_id, member_id, payment_type, amount_principal, total_paid, payment_date, notes)
            VALUES (?, ?, 'PREPAYMENT', ?, ?, ?, ?)
          `).bind(
            loan.id,
            loan.member_id,
            pAmount,
            pAmount,
            pDate,
            notes || `Partial prepayment (${emi_adjustment_mode || 'REDUCE_TENURE'})`
          ).run();

          const cycle = pDate.slice(0, 7);
          await ensureMonthlyLedger(env.DB, cycle);
          await recalculatePendingCycle(env.DB, cycle);

          await logAudit(env.DB, auth, "LOAN_PREPAID", "LOAN", loan_id, {
            member_id: loan.member_id,
            payment_amount: pAmount,
            new_outstanding: newOutstanding,
            new_emi: newEmi,
            new_tenure: newTenure,
            payment_date: pDate,
            emi_adjustment_mode
          });

          return jsonResponse({
            success: true,
            prepayment_amount: pAmount,
            new_outstanding: newOutstanding,
            new_emi: newEmi,
            new_tenure: newTenure,
            status: newStatus
          });
        }

        // Foreclose Loan (Admin Only)
        if (path === "/api/loans/foreclose" && request.method === "POST") {
          const { loan_id, foreclosure_date, notes } = await request.json();
          const fDate = foreclosure_date || new Date().toISOString().split("T")[0];
          const loan = await env.DB.prepare("SELECT * FROM loans WHERE id = ?").bind(loan_id).first();
          if (!loan || loan.status !== "ACTIVE") {
            return jsonResponse({ error: "Active loan not found" }, 400);
          }

          let effectiveRate = loan.interest_rate;
          if (loan.use_dynamic_rate === 1) {
            const ruleType = loan.loan_type === "EMI" ? "EMI_RATE_PA" : "FLEX_RATE_PM";
            effectiveRate = await getEffectiveRate(env.DB, ruleType, fDate, loan.interest_rate);
          }

          const monthlyRate = loan.loan_type === "EMI" ? (effectiveRate / 12 / 100) : (effectiveRate / 100);
          const accruedInterest = Math.round(loan.outstanding_principal * monthlyRate);

          const foreclosePenPct = await getEffectiveRate(env.DB, "FORECLOSURE_PENALTY", fDate, 0);
          const foreclosureFee = Math.round(loan.outstanding_principal * (foreclosePenPct / 100));
          const totalForeclosurePayable = loan.outstanding_principal + accruedInterest + foreclosureFee;

          await env.DB.prepare(
            "UPDATE loans SET outstanding_principal = 0, status = 'FORECLOSED' WHERE id = ?"
          ).bind(loan_id).run();

          await env.DB.prepare(`
            INSERT INTO loan_payments (loan_id, member_id, payment_type, amount_principal, amount_interest, amount_penalty, total_paid, payment_date, notes)
            VALUES (?, ?, 'FORECLOSURE', ?, ?, ?, ?, ?, ?)
          `).bind(
            loan.id,
            loan.member_id,
            loan.outstanding_principal,
            accruedInterest,
            foreclosureFee,
            totalForeclosurePayable,
            fDate,
            notes || `Full Foreclosure (Penalty: ${foreclosePenPct}%)`
          ).run();

          const cycle = fDate.slice(0, 7);
          await ensureMonthlyLedger(env.DB, cycle);
          await env.DB.prepare(`
            UPDATE monthly_ledger 
            SET loan_principal_due = loan_principal_due + ?,
                loan_principal_paid = loan_principal_paid + ?,
                loan_interest_due = loan_interest_due + ?,
                loan_interest_paid = loan_interest_paid + ?,
                late_penalty_due = late_penalty_due + ?,
                late_penalty_paid = late_penalty_paid + ?
            WHERE cycle_month = ? AND member_id = ?
          `).bind(
            loan.outstanding_principal, loan.outstanding_principal,
            accruedInterest, accruedInterest,
            foreclosureFee, foreclosureFee,
            cycle, loan.member_id
          ).run();

          await logAudit(env.DB, auth, "LOAN_FORECLOSED", "LOAN", loan_id, {
            member_id: loan.member_id,
            principal_settled: loan.outstanding_principal,
            accrued_interest: accruedInterest,
            foreclosure_fee: foreclosureFee,
            total_collected: totalForeclosurePayable,
            foreclosure_date: fDate,
            notes: notes || "Full foreclosure executed"
          });

          return jsonResponse({
            success: true,
            principal_settled: loan.outstanding_principal,
            accrued_interest: accruedInterest,
            foreclosure_fee: foreclosureFee,
            foreclosure_penalty_pct: foreclosePenPct,
            total_collected: totalForeclosurePayable,
          });
        }

        // Update / Edit Issued Loan (Admin Full Control)
        if (path === "/api/loans/update" && request.method === "POST") {
          const { loan_id, principal_amount, outstanding_principal, interest_rate, tenure_months, start_date, status, use_dynamic_rate, notes } = await request.json();
          const existing = await env.DB.prepare("SELECT * FROM loans WHERE id = ?").bind(loan_id).first();
          if (!existing) return jsonResponse({ error: "Loan not found" }, 404);

          const newPrin = principal_amount !== undefined ? Number(principal_amount) : existing.principal_amount;
          const newOut = outstanding_principal !== undefined ? Number(outstanding_principal) : existing.outstanding_principal;
          const newRate = interest_rate !== undefined ? Number(interest_rate) : existing.interest_rate;
          const newTenure = tenure_months !== undefined ? Number(tenure_months) : existing.tenure_months;
          const newStart = start_date || existing.start_date;
          const newStatus = status || existing.status;
          const newDynamic = use_dynamic_rate !== undefined ? (use_dynamic_rate ? 1 : 0) : existing.use_dynamic_rate;

          let newEmi = existing.emi_amount;
          if (existing.loan_type === "EMI") {
            const r = (newRate / 12) / 100;
            const n = newTenure || 12;
            newEmi = r === 0
              ? Math.round(newPrin / n)
              : Math.round((newPrin * r * Math.pow(1 + r, n)) / (Math.pow(1 + r, n) - 1));
          }

          await env.DB.prepare(`
            UPDATE loans
            SET principal_amount = ?,
                outstanding_principal = ?,
                interest_rate = ?,
                tenure_months = ?,
                start_date = ?,
                status = ?,
                use_dynamic_rate = ?,
                emi_amount = ?
            WHERE id = ?
          `).bind(newPrin, newOut, newRate, newTenure, newStart, newStatus, newDynamic, newEmi, loan_id).run();

          const cycle = newStart.slice(0, 7);
          await ensureMonthlyLedger(env.DB, cycle);
          await recalculatePendingCycle(env.DB, cycle);

          await logAudit(env.DB, auth, "LOAN_UPDATED", "LOAN", loan_id, {
            previous: { principal: existing.principal_amount, outstanding: existing.outstanding_principal, rate: existing.interest_rate, status: existing.status },
            updated: { principal: newPrin, outstanding: newOut, rate: newRate, status: newStatus },
            notes: notes || "Admin modified loan details"
          });

          return jsonResponse({ success: true, loan_id });
        }

        // Delete / Cancel Issued Loan (Admin Full Control)
        if (path === "/api/loans/delete" && request.method === "POST") {
          const { loan_id, reason } = await request.json();
          const existing = await env.DB.prepare("SELECT * FROM loans WHERE id = ?").bind(loan_id).first();
          if (!existing) return jsonResponse({ error: "Loan not found" }, 404);

          await env.DB.prepare("DELETE FROM loan_payments WHERE loan_id = ?").bind(loan_id).run();
          await env.DB.prepare("DELETE FROM loans WHERE id = ?").bind(loan_id).run();

          const cycle = getCurrentCycle();
          await ensureMonthlyLedger(env.DB, cycle);
          await recalculatePendingCycle(env.DB, cycle);

          await logAudit(env.DB, auth, "LOAN_DELETED", "LOAN", loan_id, {
            member_id: existing.member_id,
            loan_type: existing.loan_type,
            principal_amount: existing.principal_amount,
            outstanding_principal: existing.outstanding_principal,
            status: existing.status,
            reason: reason || "Admin cancelled/deleted loan"
          });

          return jsonResponse({ success: true, deleted_loan_id: loan_id });
        }

        // Fetch Audit Logs (Admin Only)
        if (path === "/api/audit-logs" && request.method === "GET") {
          const limit = Math.min(Number(url.searchParams.get("limit") || 100), 500);
          const entity = url.searchParams.get("entity");
          let query = "SELECT * FROM audit_logs";
          const params = [];
          if (entity && entity !== "ALL") {
            query += " WHERE entity = ?";
            params.push(entity);
          }
          query += " ORDER BY id DESC LIMIT ?";
          params.push(limit);

          const logs = await env.DB.prepare(query).bind(...params).all();
          return jsonResponse({ logs: logs.results || [] });
        }

        // Member Exit Preview (Admin Only)
        if (path === "/api/members/exit/preview" && request.method === "GET") {
          const memberId = Number(url.searchParams.get("member_id"));
          if (!memberId) return jsonResponse({ error: "Member ID required" }, 400);

          const member = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(memberId).first();
          if (!member) return jsonResponse({ error: "Member not found" }, 404);

          const dashData = await getDashboardData(env.DB, getCurrentCycle());
          const equity = dashData.equityBreakdown.find(e => e.member_id === memberId);
          if (!equity) return jsonResponse({ error: "Member equity calculation unavailable" }, 400);

          const activeLoans = await env.DB.prepare(
            "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE'"
          ).bind(memberId).all();

          return jsonResponse({
            member,
            equity,
            activeLoans: activeLoans.results,
            cashInHand: dashData.summary.cashInHand,
            canPayout: dashData.summary.cashInHand >= equity.netPayout
          });
        }

        // Member Exit Execution (Admin Only)
        if (path === "/api/members/exit" && request.method === "POST") {
          const { member_id, exit_date, payout_mode, notes } = await request.json();
          const mId = Number(member_id);
          const eDate = exit_date || new Date().toISOString().split("T")[0];

          const member = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(mId).first();
          if (!member || member.active !== 1) {
            return jsonResponse({ error: "Active member not found" }, 400);
          }

          const dashData = await getDashboardData(env.DB, getCurrentCycle());
          const equity = dashData.equityBreakdown.find(e => e.member_id === mId);
          if (!equity) {
            return jsonResponse({ error: "Unable to calculate member equity for exit" }, 400);
          }

          if (equity.netPayout > 0 && equity.netPayout > dashData.summary.cashInHand) {
            return jsonResponse({
              error: `Insufficient group cash! Net exit payout is ₹${equity.netPayout.toLocaleString("en-IN")}, but cash in hand is only ₹${dashData.summary.cashInHand.toLocaleString("en-IN")}.`
            }, 400);
          }

          await env.DB.prepare(`
            UPDATE loans 
            SET outstanding_principal = 0, status = 'CLOSED' 
            WHERE member_id = ? AND status = 'ACTIVE'
          `).bind(mId).run();

          await env.DB.prepare(`
            INSERT INTO member_exits (
              member_id, exit_date, total_savings, profit_share, loan_deduction, dues_deduction, net_payout, payout_mode, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(
            mId,
            eDate,
            equity.ownSavings,
            equity.profitShare,
            equity.activeLoanDeduction,
            equity.pendingDuesDeduction,
            equity.netPayout,
            payout_mode || "Bank Transfer",
            notes || "Member voluntary exit from group"
          ).run();

          await env.DB.prepare(`
            UPDATE members 
            SET active = 0, exit_date = ?, exit_payout = ?, exit_notes = ?
            WHERE id = ?
          `).bind(eDate, equity.netPayout, notes || "Exited", mId).run();

          await logAudit(env.DB, auth, "MEMBER_EXIT", "MEMBER", mId, {
            member_name: member.name,
            exit_date: eDate,
            total_savings: equity.ownSavings,
            profit_share: equity.profitShare,
            loan_deduction: equity.activeLoanDeduction,
            dues_deduction: equity.pendingDuesDeduction,
            net_payout: equity.netPayout,
            payout_mode: payout_mode || "Bank Transfer"
          });

          return jsonResponse({
            success: true,
            member_name: member.name,
            exit_date: eDate,
            total_savings: equity.ownSavings,
            profit_share: equity.profitShare,
            loan_deduction: equity.activeLoanDeduction,
            dues_deduction: equity.pendingDuesDeduction,
            net_payout: equity.netPayout
          });
        }

        // Quick Attendance Toggle (Admin Only - Mark Present/Absent & Apply/Clear Absence Fine)
        if (path === "/api/ledger/attendance" && request.method === "POST") {
          const { id, attended: attendedInput } = await request.json();
          const row = await env.DB.prepare("SELECT * FROM monthly_ledger WHERE id = ?").bind(id).first();
          if (!row) return jsonResponse({ error: "Ledger row not found" }, 404);

          const cycleDate = `${row.cycle_month}-01`;
          const activeAbsenceFine = await getEffectiveRate(env.DB, "ABSENCE_FINE", cycleDate, 100);
          const attended = attendedInput ? 1 : 0;
          const absenceFineDue = attended === 0 ? activeAbsenceFine : 0;

          const totalDue = row.saving_due + row.loan_principal_due + row.loan_interest_due + row.late_penalty_due + absenceFineDue;
          const totalPaid = row.saving_paid + row.loan_principal_paid + row.loan_interest_paid + row.late_penalty_paid + row.absence_fine_paid;
          const status = totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING");

          await env.DB.prepare(`
            UPDATE monthly_ledger
            SET attended = ?, absence_fine_due = ?, applied_absence_fine_rate = ?, status = ?
            WHERE id = ?
          `).bind(attended, absenceFineDue, activeAbsenceFine, status, row.id).run();

          await logAudit(env.DB, auth, "ATTENDANCE_UPDATED", "LEDGER", row.id, {
            member_id: row.member_id,
            cycle_month: row.cycle_month,
            attended: Boolean(attended),
            absence_fine_due: absenceFineDue,
            status
          });

          return jsonResponse({ success: true, attended, absence_fine_due: absenceFineDue, status });
        }

        // Single Monthly Collection Update (Admin Only)
        if (path === "/api/ledger/update" && request.method === "POST") {
          const body = await request.json();
          const row = await env.DB.prepare("SELECT * FROM monthly_ledger WHERE id = ?").bind(body.id).first();
          if (!row) return jsonResponse({ error: "Ledger row not found" }, 404);

          const cycleDate = `${row.cycle_month}-01`;
          const activeAbsenceFine = await getEffectiveRate(env.DB, "ABSENCE_FINE", cycleDate, 100);
          const activeSavingsPenPct = await getEffectiveRate(env.DB, "LATE_SAVINGS_PENALTY", cycleDate, 10.0);
          const activeLatePenPct = await getEffectiveRate(env.DB, "LATE_INT_PENALTY", cycleDate, 5.0);

          const attended = body.attended ? 1 : 0;
          const absenceFineDue = attended === 0 ? activeAbsenceFine : 0;

          let latePenaltyDue = Number(row.late_penalty_due);
          let interestLateApplied = row.interest_late_applied;
          let appliedPenaltyPct = row.applied_penalty_pct || activeLatePenPct;

          if (body.apply_late_penalty && !row.interest_late_applied) {
            const unpaidSaving = Math.max(0, row.saving_due - Number(body.saving_paid || 0));
            const unpaidPrin = Math.max(0, row.loan_principal_due - Number(body.loan_principal_paid || 0));
            const unpaidInt = Math.max(0, row.loan_interest_due - Number(body.loan_interest_paid || 0));
            const savingsFine = Math.round(unpaidSaving * (activeSavingsPenPct / 100));
            const loanFine = Math.round((unpaidPrin + unpaidInt) * (activeLatePenPct / 100));
            if (savingsFine + loanFine > 0) {
              latePenaltyDue += savingsFine + loanFine;
              interestLateApplied = 1;
              appliedPenaltyPct = activeLatePenPct;
            }
          }

          const totalDue = row.saving_due + row.loan_principal_due + row.loan_interest_due + latePenaltyDue + absenceFineDue;
          const totalPaid =
            Number(body.saving_paid) +
            Number(body.loan_principal_paid) +
            Number(body.loan_interest_paid) +
            Number(body.late_penalty_paid) +
            Number(body.absence_fine_paid);

          const status = totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING");

          const principalDelta = Number(body.loan_principal_paid) - row.loan_principal_paid;
          if (principalDelta !== 0) {
            const activeLoan = await env.DB.prepare(
              "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE' ORDER BY id ASC LIMIT 1"
            ).bind(row.member_id).first();
            if (activeLoan) {
              const newOut = Math.max(0, activeLoan.outstanding_principal - principalDelta);
              const newStatus = newOut === 0 ? "CLOSED" : "ACTIVE";
              await env.DB.prepare(
                "UPDATE loans SET outstanding_principal = ?, status = ? WHERE id = ?"
              ).bind(newOut, newStatus, activeLoan.id).run();
            }
          }

          await env.DB.prepare(`
            UPDATE monthly_ledger SET
              attended = ?,
              absence_fine_due = ?,
              applied_absence_fine_rate = ?,
              saving_paid = ?,
              loan_principal_paid = ?,
              loan_interest_paid = ?,
              late_penalty_due = ?,
              late_penalty_paid = ?,
              applied_penalty_pct = ?,
              absence_fine_paid = ?,
              interest_late_applied = ?,
              status = ?,
              paid_date = ?
            WHERE id = ?
          `).bind(
            attended,
            absenceFineDue,
            activeAbsenceFine,
            Number(body.saving_paid),
            Number(body.loan_principal_paid),
            Number(body.loan_interest_paid),
            latePenaltyDue,
            Number(body.late_penalty_paid),
            appliedPenaltyPct,
            Number(body.absence_fine_paid),
            interestLateApplied,
            status,
            status === "PAID" ? new Date().toISOString().split("T")[0] : null,
            row.id
          ).run();

          await logAudit(env.DB, auth, "LEDGER_COLLECTED", "LEDGER", row.id, {
            member_id: row.member_id,
            cycle_month: row.cycle_month,
            saving_paid: Number(body.saving_paid),
            loan_principal_paid: Number(body.loan_principal_paid),
            loan_interest_paid: Number(body.loan_interest_paid),
            late_penalty_paid: Number(body.late_penalty_paid),
            absence_fine_paid: Number(body.absence_fine_paid),
            status
          });

          return jsonResponse({ success: true });
        }



        // Bulk Monthly Collection (Admin Only)
        // Multi-member select & batch collect
        if (path === "/api/ledger/bulk-collect" && request.method === "POST") {
          const { items, payment_date } = await request.json();
          if (!Array.isArray(items) || items.length === 0) {
            return jsonResponse({ error: "No members selected for bulk collection." }, 400);
          }

          const payDate = payment_date || new Date().toISOString().split("T")[0];
          let totalCollectedSum = 0;
          let updatedCount = 0;

          for (const item of items) {
            const row = await env.DB.prepare("SELECT * FROM monthly_ledger WHERE id = ?").bind(item.id).first();
            if (!row) continue;

            const cycleDate = `${row.cycle_month}-01`;
            const activeAbsenceFine = await getEffectiveRate(env.DB, "ABSENCE_FINE", cycleDate, 100);
            const activeLatePenPct = await getEffectiveRate(env.DB, "LATE_INT_PENALTY", cycleDate, 5.0);

            const attended = item.attended ? 1 : 0;
            const absenceFineDue = attended === 0 ? activeAbsenceFine : 0;

            let latePenaltyDue = Number(row.late_penalty_due);
            let appliedPenaltyPct = row.applied_penalty_pct || activeLatePenPct;

            const savingPaid = Number(item.saving_paid !== undefined ? item.saving_paid : row.saving_due);
            const prinPaid = Number(item.loan_principal_paid !== undefined ? item.loan_principal_paid : row.loan_principal_due);
            const intPaid = Number(item.loan_interest_paid !== undefined ? item.loan_interest_paid : row.loan_interest_due);
            const latePaid = Number(item.late_penalty_paid !== undefined ? item.late_penalty_paid : latePenaltyDue);
            const finePaid = Number(item.absence_fine_paid !== undefined ? item.absence_fine_paid : absenceFineDue);

            const totalDue = row.saving_due + row.loan_principal_due + row.loan_interest_due + latePenaltyDue + absenceFineDue;
            const totalPaid = savingPaid + prinPaid + intPaid + latePaid + finePaid;

            const status = totalPaid >= totalDue ? "PAID" : (totalPaid > 0 ? "PARTIAL" : "PENDING");

            const principalDelta = prinPaid - row.loan_principal_paid;
            if (principalDelta !== 0) {
              const activeLoan = await env.DB.prepare(
                "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE' ORDER BY id ASC LIMIT 1"
              ).bind(row.member_id).first();
              if (activeLoan) {
                const newOut = Math.max(0, activeLoan.outstanding_principal - principalDelta);
                const newStatus = newOut === 0 ? "CLOSED" : "ACTIVE";
                await env.DB.prepare(
                  "UPDATE loans SET outstanding_principal = ?, status = ? WHERE id = ?"
                ).bind(newOut, newStatus, activeLoan.id).run();
              }
            }

            await env.DB.prepare(`
              UPDATE monthly_ledger SET
                attended = ?,
                absence_fine_due = ?,
                applied_absence_fine_rate = ?,
                saving_paid = ?,
                loan_principal_paid = ?,
                loan_interest_paid = ?,
                late_penalty_due = ?,
                late_penalty_paid = ?,
                applied_penalty_pct = ?,
                absence_fine_paid = ?,
                status = ?,
                paid_date = ?
              WHERE id = ?
            `).bind(
              attended,
              absenceFineDue,
              activeAbsenceFine,
              savingPaid,
              prinPaid,
              intPaid,
              latePenaltyDue,
              latePaid,
              appliedPenaltyPct,
              finePaid,
              status,
              status === "PAID" ? payDate : null,
              row.id
            ).run();

            totalCollectedSum += totalPaid;
            updatedCount++;
          }

          await logAudit(env.DB, auth, "BULK_COLLECTED", "LEDGER", null, {
            count: updatedCount,
            total_collected: totalCollectedSum,
            payment_date: payDate
          });

          return jsonResponse({
            success: true,
            count: updatedCount,
            total_collected: totalCollectedSum
          });
        }

        if (path === "/api/notify-emails" && request.method === "POST") {
          const { cycle } = await request.json();
          const result = await sendMonthlyEmails(env, cycle || getCurrentCycle());
          return jsonResponse(result);
        }

        if (path === "/api/settlement" && request.method === "GET") {
          const mode = url.searchParams.get("mode") || "EQUAL";
          return jsonResponse(await calculateFinalSettlement(env.DB, mode));
        }

        return jsonResponse({ error: "Not Found" }, 404);
      } catch (err) {
        return jsonResponse({ error: err.message }, 500);
      }
    }

    return new Response("Not Found", { status: 404 });
  },

  async scheduled(event, env, ctx) {
    const cycle = getCurrentCycle();
    ctx.waitUntil(sendMonthlyEmails(env, cycle));
  },
};

// ============================================================================
// AUTH & RBAC HELPERS
// ============================================================================

function parseJwt(token) {
  try {
    const base64Url = token.split(".")[1];
    const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
    const jsonPayload = decodeURIComponent(
      atob(base64)
        .split("")
        .map(c => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
        .join("")
    );
    return JSON.parse(jsonPayload);
  } catch (e) {
    return null;
  }
}

function getBearerToken(request) {
  const authHeader = request.headers.get("Authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.substring(7).trim();
  }
  return request.headers.get("X-Auth-Token") || "";
}

async function logAudit(DB, auth, action, entity, entityId, details) {
  try {
    const timestamp = new Date().toISOString();
    const email = (auth && auth.user && auth.user.email) ? auth.user.email : "admin@pragati.local";
    const userId = (auth && auth.user && auth.user.id !== undefined) ? auth.user.id : null;
    const role = (auth && auth.role) ? auth.role : "ADMIN";
    const detailsStr = typeof details === "object" ? JSON.stringify(details) : String(details);

    await DB.prepare(`
      INSERT INTO audit_logs (timestamp, user_id, email, role, action, entity, entity_id, details)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(timestamp, userId, email, role, action, entity, entityId || null, detailsStr).run();
  } catch (err) {
    console.error("Failed to write audit log:", err);
  }
}

async function getAuthContext(request, DB, settings) {
  const pin = request.headers.get("X-Admin-Pin");
  if (pin && pin === settings.admin_pin) {
    return {
      authenticated: true,
      role: "ADMIN",
      user: { id: 0, name: "Club Administrator", email: settings.admin_email || "admin@pragati.local" }
    };
  }

  const token = getBearerToken(request);
  if (!token) return { authenticated: false, role: "GUEST" };

  const session = await DB.prepare(`
    SELECT * FROM sessions WHERE token = ? AND expires_at > datetime('now')
  `).bind(token).first();

  if (!session) return { authenticated: false, role: "GUEST" };

  if (session.user_type === "ADMIN") {
    return { authenticated: true, role: "ADMIN", user: { id: 0, name: session.name, email: session.email } };
  }

  const member = await DB.prepare("SELECT * FROM members WHERE id = ?").bind(session.member_id).first();
  return {
    authenticated: true,
    role: "MEMBER",
    user: { id: session.member_id, name: session.name, email: session.email },
    member,
  };
}

async function handleUserLogin(DB, settings, { email, name, avatarUrl, googleSub }) {
  const cleanEmail = email.toLowerCase().trim();
  const adminEmail = (settings.admin_email || "").toLowerCase().trim();

  const isAdmin = adminEmail && cleanEmail === adminEmail;
  let member = await DB.prepare(
    "SELECT * FROM members WHERE LOWER(email) = ? ORDER BY is_approved DESC, id ASC"
  ).bind(cleanEmail).first();

  if (!member && !isAdmin) {
    await DB.prepare(`
      INSERT INTO members (name, email, is_approved, active, google_sub, avatar_url)
      VALUES (?, ?, 0, 1, ?, ?)
    `).bind(name, cleanEmail, googleSub, avatarUrl).run();
    member = await DB.prepare("SELECT * FROM members WHERE LOWER(email) = ?").bind(cleanEmail).first();
  } else if (member) {
    await DB.prepare("UPDATE members SET avatar_url = ?, google_sub = ? WHERE id = ?")
      .bind(avatarUrl || member.avatar_url, googleSub || member.google_sub, member.id).run();
  }

  if (!isAdmin && member && member.is_approved === 0) {
    return jsonResponse({
      authenticated: true,
      approved: false,
      role: "MEMBER",
      email: cleanEmail,
      name: member.name || name,
      message: "Your Google account has been registered, but requires approval by the group administrator before you can view financial records."
    });
  }

  const token = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 7 * 86400 * 1000).toISOString();
  const userType = isAdmin ? "ADMIN" : "MEMBER";
  const memberId = member ? member.id : null;

  await DB.prepare(`
    INSERT INTO sessions (token, user_type, member_id, email, name, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(token, userType, memberId, cleanEmail, name, expiresAt).run();

  return jsonResponse({
    authenticated: true,
    approved: true,
    token,
    role: userType,
    user: { id: memberId, name, email: cleanEmail, avatarUrl },
    member,
  });
}

async function getMemberPersonalData(DB, memberId, requestedCycle = null, asOfDate = null) {
  const member = await DB.prepare("SELECT * FROM members WHERE id = ?").bind(memberId).first();
  if (!member) return null;

  const settings = await DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  const startMo = (settings && settings.ledger_start_month) || "2027-01";
  const curMo = getCurrentCycle();
  const cycle = requestedCycle || (startMo > curMo ? startMo : curMo);
  const asOf = asOfDate || new Date().toISOString().split("T")[0];

  await ensureMonthlyLedger(DB, cycle, asOf);

  const dashData = await getDashboardData(DB, cycle, asOf);
  const equity = dashData.equityBreakdown.find(e => e.member_id === memberId) || {
    ownSavings: member.historical_savings,
    profitShare: 0,
    grossValue: member.historical_savings,
    activeLoanDeduction: 0,
    pendingDuesDeduction: 0,
    netPayout: member.historical_savings,
    maxLoanAllowed: Math.floor(member.historical_savings * 2),
  };

  const myLoans = await DB.prepare(`
    SELECT * FROM loans WHERE member_id = ? ORDER BY start_date DESC
  `).bind(memberId).all();

  const myLedgerHistory = await DB.prepare(`
    SELECT * FROM monthly_ledger WHERE member_id = ? ORDER BY cycle_month DESC LIMIT 24
  `).bind(memberId).all();

  const myPaymentHistory = await DB.prepare(`
    SELECT * FROM loan_payments WHERE member_id = ? ORDER BY payment_date DESC LIMIT 15
  `).bind(memberId).all();

  let myPaymentRequests = [];
  try {
    const prRes = await DB.prepare(`
      SELECT * FROM payment_requests WHERE member_id = ? ORDER BY id DESC LIMIT 15
    `).bind(memberId).all();
    myPaymentRequests = prRes.results || [];
  } catch (_) {}

  const currentRow = dashData.ledger.find(r => r.member_id === memberId)
    || myLedgerHistory.results.find(r => r.cycle_month === cycle)
    || null;

  const pendingMonthsRows = myLedgerHistory.results.filter(r => r.status !== "PAID");

  return {
    member: {
      id: member.id,
      name: member.name,
      email: member.email,
      phone: member.phone,
      is_approved: member.is_approved,
      avatar_url: member.avatar_url,
    },
    savings: {
      historical_savings: member.historical_savings,
      total_accumulated_savings: equity.ownSavings,
      max_loan_allowed: equity.maxLoanAllowed,
    },
    profitShare: equity.profitShare,
    netBelongingEquity: equity.netPayout,
    loans: myLoans.results,
    activeLoansCount: myLoans.results.filter(l => l.status === "ACTIVE").length,
    activeLoansBalance: equity.activeLoanDeduction,
    meetingDateForCycle: dashData.meetingDateForCycle,
    currentCycleDemand: currentRow,
    pendingMonthsRows,
    ledgerHistory: myLedgerHistory.results,
    paymentHistory: myPaymentHistory.results,
    myPaymentRequests,
    clubSummary: {
      totalCollectedToday: dashData.summary.totalCollectedToday,
      totalGroupNetWorth: dashData.summary.totalGroupNetWorth,
      cashInHand: dashData.summary.cashInHand,
      activeLoansPrincipal: dashData.summary.activeLoansPrincipal,
      activeMembersCount: dashData.summary.activeMembersCount,
    }
  };
}

// ============================================================================
// EFFECTIVE-DATED RATE RESOLVER & DASHBOARD AGGREGATOR
// ============================================================================

function getCurrentCycle() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
}

async function getEffectiveRate(DB, ruleType, targetDate, fallbackValue) {
  const row = await DB.prepare(`
    SELECT rate_value FROM rate_schedules
    WHERE rule_type = ?
      AND effective_from <= ?
      AND (effective_to IS NULL OR effective_to = '' OR effective_to >= ?)
    ORDER BY effective_from DESC
    LIMIT 1
  `).bind(ruleType, targetDate, targetDate).first();

  return row ? Number(row.rate_value) : fallbackValue;
}

async function computeMemberCycleDemand(DB, memberId, cycleDate) {
  const loans = await DB.prepare(
    "SELECT * FROM loans WHERE member_id = ? AND status = 'ACTIVE'"
  ).bind(memberId).all();

  let principalDue = 0;
  let interestDue = 0;
  const rateNotes = [];

  for (const loan of loans.results) {
    let effectiveRate = loan.interest_rate;
    if (loan.use_dynamic_rate === 1) {
      const ruleType = loan.loan_type === "EMI" ? "EMI_RATE_PA" : "FLEX_RATE_PM";
      effectiveRate = await getEffectiveRate(DB, ruleType, cycleDate, loan.interest_rate);
    }

    if (loan.loan_type === "EMI") {
      const monthlyRate = (effectiveRate / 12) / 100;
      const intPart = Math.round(loan.outstanding_principal * monthlyRate);
      let activeEmi = loan.emi_amount;
      if (loan.use_dynamic_rate === 1 && effectiveRate !== loan.interest_rate && loan.tenure_months > 0) {
        const n = loan.tenure_months;
        activeEmi = monthlyRate === 0
          ? Math.round(loan.principal_amount / n)
          : Math.round((loan.principal_amount * monthlyRate * Math.pow(1 + monthlyRate, n)) / (Math.pow(1 + monthlyRate, n) - 1));
      }
      const prinPart = Math.min(loan.outstanding_principal, Math.max(0, activeEmi - intPart));
      interestDue += intPart;
      principalDue += prinPart;
      rateNotes.push(`EMI@${effectiveRate}%pa`);
    } else if (loan.loan_type === "FLEX") {
      const intPart = Math.round(loan.outstanding_principal * (effectiveRate / 100));
      interestDue += intPart;
      rateNotes.push(`Flex@${effectiveRate}%pm`);
    }
  }

  return {
    principalDue,
    interestDue,
    rateInfo: rateNotes.join(", "),
  };
}

function getMonthDiff(fromCycle, toCycle) {
  const [fy, fm] = fromCycle.split("-").map(Number);
  const [ty, tm] = toCycle.split("-").map(Number);
  return Math.max(1, (ty - fy) * 12 + (tm - fm));
}

function getMeetingDayForCycle(settings, cycle) {
  const eff = (settings && settings.meeting_day_effective_from) || "2015-01";
  const rawDay = (cycle >= eff)
    ? (Number(settings && settings.meeting_day) || 15)
    : (Number(settings && settings.prev_meeting_day) || 15);
  const [y, m] = cycle.split("-").map(Number);
  const maxDays = new Date(y, m, 0).getDate();
  return Math.min(Math.max(1, rawDay), maxDays);
}

function getMeetingDateForCycle(settings, cycle) {
  const d = getMeetingDayForCycle(settings, cycle);
  return `${cycle}-${String(d).padStart(2, "0")}`;
}

async function computePendingMonthsFine(DB, memberId, cycle, savingsPenaltyPct, loanPenaltyPct, settings = null, asOfDate = null) {
  if (!settings) {
    settings = await DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  }
  const asOf = asOfDate || new Date().toISOString().split("T")[0];
  const startMonth = (settings && settings.ledger_start_month) || "2027-01";

  const rows = await DB.prepare(`
    SELECT cycle_month, saving_due, saving_paid, loan_principal_due, loan_principal_paid,
           loan_interest_due, loan_interest_paid, status, paid_date
    FROM monthly_ledger
    WHERE member_id = ? AND cycle_month >= ? AND cycle_month <= ? AND status != 'PAID'
    ORDER BY cycle_month ASC
  `).bind(memberId, startMonth, cycle).all();

  let totalPendingSavings = 0;
  let totalPendingPrincipal = 0;
  let totalPendingInterest = 0;
  const breakdown = [];

  for (const p of (rows.results || [])) {
    const sav = Math.max(0, (p.saving_due || 0) - (p.saving_paid || 0));
    const prin = Math.max(0, (p.loan_principal_due || 0) - (p.loan_principal_paid || 0));
    const intr = Math.max(0, (p.loan_interest_due || 0) - (p.loan_interest_paid || 0));
    const rowTotal = sav + prin + intr;
    if (rowTotal <= 0) continue;

    const meetingDate = getMeetingDateForCycle(settings, p.cycle_month);
    // Only apply fine if the evaluation date is strictly past that month's meeting date (e.g. > 15th)
    if (asOf <= meetingDate) continue;
    // If paid on or before meeting date, no fine
    if (p.paid_date && p.paid_date <= meetingDate) continue;

    const isCurrentCycle = p.cycle_month === cycle;
    const monthsOverdue = isCurrentCycle ? 1 : getMonthDiff(p.cycle_month, cycle);
    totalPendingSavings += sav;
    totalPendingPrincipal += prin;
    totalPendingInterest += intr;
    const savingsFine = Math.round(sav * (savingsPenaltyPct / 100) * monthsOverdue);
    const loanFine = Math.round((prin + intr) * (loanPenaltyPct / 100));
    const fine = savingsFine + loanFine;

    breakdown.push({
      cycle_month: p.cycle_month,
      meeting_date: meetingDate,
      is_current_cycle: isCurrentCycle,
      months_overdue: monthsOverdue,
      saving_pending: sav,
      principal_pending: prin,
      interest_pending: intr,
      savings_fine: savingsFine,
      loan_fine: loanFine,
      savings_pct: savingsPenaltyPct,
      loan_pct: loanPenaltyPct,
      total_pending: rowTotal,
      fine
    });
  }

  const totalPendingBase = totalPendingSavings + totalPendingPrincipal + totalPendingInterest;
  const totalFine = breakdown.reduce((sum, b) => sum + b.fine, 0);

  return {
    asOfDate: asOf,
    meetingDateForCycle: getMeetingDateForCycle(settings, cycle),
    totalPendingSavings,
    totalPendingPrincipal,
    totalPendingInterest,
    totalPendingBase,
    totalFine,
    pendingMonthsCount: breakdown.length,
    breakdown
  };
}

async function ensureMonthlyLedger(DB, cycle, asOfDate = null) {
  const cfg = await DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  const members = await DB.prepare("SELECT * FROM members WHERE active = 1 AND is_approved = 1").all();
  const cycleDate = `${cycle}-01`;

  const activeSavingsPenPct = await getEffectiveRate(DB, "LATE_SAVINGS_PENALTY", cycleDate, 10.0);
  const activePenaltyPct = await getEffectiveRate(DB, "LATE_INT_PENALTY", cycleDate, 5.0);
  const activeAbsenceFine = await getEffectiveRate(DB, "ABSENCE_FINE", cycleDate, 100.0);

  for (const m of members.results) {
    const existing = await DB.prepare(
      "SELECT id, status, interest_late_applied, late_penalty_paid FROM monthly_ledger WHERE cycle_month = ? AND member_id = ?"
    ).bind(cycle, m.id).first();

    if (!existing) {
      const demand = await computeMemberCycleDemand(DB, m.id, cycleDate);
      await DB.prepare(`
        INSERT INTO monthly_ledger (
          cycle_month, member_id, saving_due, loan_principal_due, loan_interest_due,
          late_penalty_due, applied_interest_rate_info, applied_penalty_pct, applied_absence_fine_rate
        )
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
      `).bind(
        cycle,
        m.id,
        cfg.monthly_saving_amount || 1000,
        demand.principalDue,
        demand.interestDue,
        demand.rateInfo,
        activePenaltyPct,
        activeAbsenceFine
      ).run();
    }

    const row = existing || await DB.prepare(
      "SELECT id, status, interest_late_applied, late_penalty_paid FROM monthly_ledger WHERE cycle_month = ? AND member_id = ?"
    ).bind(cycle, m.id).first();

    const pendingFine = await computePendingMonthsFine(DB, m.id, cycle, activeSavingsPenPct, activePenaltyPct, cfg, asOfDate);

    if (row && row.status !== "PAID" && !row.interest_late_applied && (row.late_penalty_paid || 0) === 0) {
      await DB.prepare(`
        UPDATE monthly_ledger
        SET late_penalty_due = ?, applied_penalty_pct = ?
        WHERE id = ?
      `).bind(pendingFine.totalFine, activePenaltyPct, row.id).run();
    }
  }
}

async function recalculatePendingCycle(DB, cycle, asOfDate = null) {
  const cfg = await DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  const cycleDate = `${cycle}-01`;
  const activeSavingsPenPct = await getEffectiveRate(DB, "LATE_SAVINGS_PENALTY", cycleDate, 10.0);
  const activePenaltyPct = await getEffectiveRate(DB, "LATE_INT_PENALTY", cycleDate, 5.0);
  const activeAbsenceFine = await getEffectiveRate(DB, "ABSENCE_FINE", cycleDate, 100.0);

  const rows = await DB.prepare(
    "SELECT * FROM monthly_ledger WHERE cycle_month = ? AND status != 'PAID'"
  ).bind(cycle).all();

  for (const r of rows.results) {
    const demand = await computeMemberCycleDemand(DB, r.member_id, cycleDate);
    const absenceFineDue = r.attended === 0 ? activeAbsenceFine : 0;
    const pendingFine = await computePendingMonthsFine(DB, r.member_id, cycle, activeSavingsPenPct, activePenaltyPct, cfg, asOfDate);
    const latePenaltyDue = (!r.interest_late_applied && (r.late_penalty_paid || 0) === 0)
      ? pendingFine.totalFine
      : r.late_penalty_due;

    await DB.prepare(`
      UPDATE monthly_ledger
      SET loan_principal_due = ?,
          loan_interest_due = ?,
          applied_interest_rate_info = ?,
          late_penalty_due = ?,
          absence_fine_due = ?,
          applied_absence_fine_rate = ?,
          applied_penalty_pct = ?
      WHERE id = ?
    `).bind(
      demand.principalDue,
      demand.interestDue,
      demand.rateInfo,
      latePenaltyDue,
      absenceFineDue,
      activeAbsenceFine,
      activePenaltyPct,
      r.id
    ).run();
  }
}

async function getDashboardData(DB, cycle, asOfDate = null) {
  const asOf = asOfDate || new Date().toISOString().split("T")[0];
  await ensureMonthlyLedger(DB, cycle, asOf);
  const cycleDate = `${cycle}-01`;

  const settings = await DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  const rateSchedules = await DB.prepare(
    "SELECT * FROM rate_schedules ORDER BY rule_type ASC, effective_from DESC"
  ).all();

  const activeRulesForCycle = {
    EMI_RATE_PA: await getEffectiveRate(DB, "EMI_RATE_PA", cycleDate, 10.0),
    FLEX_RATE_PM: await getEffectiveRate(DB, "FLEX_RATE_PM", cycleDate, 1.0),
    LATE_SAVINGS_PENALTY: await getEffectiveRate(DB, "LATE_SAVINGS_PENALTY", cycleDate, 10.0),
    LATE_INT_PENALTY: await getEffectiveRate(DB, "LATE_INT_PENALTY", cycleDate, 5.0),
    ABSENCE_FINE: await getEffectiveRate(DB, "ABSENCE_FINE", cycleDate, 100.0),
    FORECLOSURE_PENALTY: await getEffectiveRate(DB, "FORECLOSURE_PENALTY", cycleDate, 0.0),
  };

  const members = await DB.prepare("SELECT * FROM members WHERE active = 1 ORDER BY name ASC").all();
  const exitedMembers = await DB.prepare("SELECT * FROM members WHERE active = 0 ORDER BY exit_date DESC").all();
  
  const loans = await DB.prepare(`
    SELECT l.*, m.name as member_name 
    FROM loans l JOIN members m ON l.member_id = m.id 
    WHERE l.status = 'ACTIVE'
  `).all();

  const ledger = await DB.prepare(`
    SELECT ml.*, m.name as member_name, m.email as member_email 
    FROM monthly_ledger ml JOIN members m ON ml.member_id = m.id 
    WHERE ml.cycle_month = ? ORDER BY m.name ASC
  `).bind(cycle).all();

  const histSavingsRow = await DB.prepare(
    "SELECT COALESCE(SUM(historical_savings), 0) as hist FROM members"
  ).first();

  const ledgerTotals = await DB.prepare(`
    SELECT 
      COALESCE(SUM(saving_paid), 0) as total_savings_paid,
      COALESCE(SUM(loan_interest_paid), 0) as total_interest_paid,
      COALESCE(SUM(late_penalty_paid), 0) as total_late_penalties_paid,
      COALESCE(SUM(absence_fine_paid), 0) as total_absence_fines_paid
    FROM monthly_ledger
  `).first();

  const exitTotals = await DB.prepare(
    "SELECT COALESCE(SUM(net_payout), 0) as total_exited_payouts FROM member_exits"
  ).first();

  const totalMemberSavings = histSavingsRow.hist + ledgerTotals.total_savings_paid;
  const totalInterestEarned = ledgerTotals.total_interest_paid;
  const totalPenaltiesEarned = ledgerTotals.total_late_penalties_paid + ledgerTotals.total_absence_fines_paid;
  const earnedIncome = totalInterestEarned + totalPenaltiesEarned + (settings.opening_corpus_adjustment || 0);

  const totalGroupNetWorth = totalMemberSavings + earnedIncome - exitTotals.total_exited_payouts;
  const activeLoansPrincipal = loans.results.reduce((acc, l) => acc + l.outstanding_principal, 0);
  const cashInHand = Math.max(0, totalGroupNetWorth - activeLoansPrincipal);
  const totalCollectedToday = totalMemberSavings + totalInterestEarned + totalPenaltiesEarned + (settings.opening_corpus_adjustment || 0);

  const memberLedgerStats = await DB.prepare(`
    SELECT member_id,
      COALESCE(SUM(saving_paid), 0) as paid_savings,
      COALESCE(SUM(saving_due - saving_paid), 0) as unpaid_savings,
      COALESCE(SUM((saving_due + loan_principal_due + loan_interest_due + late_penalty_due + absence_fine_due) - 
                   (saving_paid + loan_principal_paid + loan_interest_paid + late_penalty_paid + absence_fine_paid)), 0) as unpaid_dues
    FROM monthly_ledger GROUP BY member_id
  `).all();

  const statsMap = {};
  for (const s of memberLedgerStats.results) statsMap[s.member_id] = s;

  const activeLoanMap = {};
  for (const l of loans.results) {
    activeLoanMap[l.member_id] = (activeLoanMap[l.member_id] || 0) + l.outstanding_principal;
  }

  const activeMemberCount = members.results.length || 1;
  const totalActiveSavings = members.results.reduce((acc, m) => {
    const s = statsMap[m.id] || { paid_savings: 0 };
    return acc + m.historical_savings + s.paid_savings;
  }, 0) || 1;

  const equityBreakdown = members.results.map(m => {
    const s = statsMap[m.id] || { paid_savings: 0, unpaid_dues: 0 };
    const ownSavings = m.historical_savings + s.paid_savings;
    
    const profitShare = settings.exit_profit_share_mode === "PRORATA"
      ? Math.round((ownSavings / totalActiveSavings) * earnedIncome)
      : Math.round(earnedIncome / activeMemberCount);

    const grossValue = ownSavings + profitShare;
    const activeLoanDeduction = activeLoanMap[m.id] || 0;
    const pendingDuesDeduction = Math.max(0, s.unpaid_dues);
    const netPayout = grossValue - activeLoanDeduction - pendingDuesDeduction;

    const maxMultiplier = settings.max_loan_savings_pct || 200;
    const maxLoanAllowed = Math.floor(ownSavings * (maxMultiplier / 100));

    return {
      member_id: m.id,
      name: m.name,
      email: m.email,
      phone: m.phone,
      is_approved: m.is_approved,
      ownSavings,
      profitShare,
      grossValue,
      activeLoanDeduction,
      pendingDuesDeduction,
      netPayout,
      sharePct: totalGroupNetWorth > 0 ? ((grossValue / totalGroupNetWorth) * 100).toFixed(1) : 0,
      maxLoanAllowed,
    };
  });

  const recentPayments = await DB.prepare(`
    SELECT lp.*, m.name as member_name, l.loan_type
    FROM loan_payments lp
    JOIN members m ON lp.member_id = m.id
    JOIN loans l ON lp.loan_id = l.id
    ORDER BY lp.created_at DESC LIMIT 15
  `).all();

  const exitHistory = await DB.prepare(`
    SELECT me.*, m.name as member_name 
    FROM member_exits me
    JOIN members m ON me.member_id = m.id
    ORDER BY me.created_at DESC
  `).all();

  const ledgerWithPendingInfo = [];
  let cycleSavingPaid = 0;
  let cyclePrinPaid = 0;
  let cycleIntPaid = 0;
  let cyclePenPaid = 0;
  let cycleAbsPaid = 0;

  for (const row of ledger.results) {
    cycleSavingPaid += Number(row.saving_paid || 0);
    cyclePrinPaid += Number(row.loan_principal_paid || 0);
    cycleIntPaid += Number(row.loan_interest_paid || 0);
    cyclePenPaid += Number(row.late_penalty_paid || 0);
    cycleAbsPaid += Number(row.absence_fine_paid || 0);

    const pendingInfo = await computePendingMonthsFine(
      DB,
      row.member_id,
      cycle,
      activeRulesForCycle.LATE_SAVINGS_PENALTY,
      activeRulesForCycle.LATE_INT_PENALTY,
      settings,
      asOf
    );
    ledgerWithPendingInfo.push({
      ...row,
      pending_fine_info: pendingInfo,
    });
  }

  const cycleLoanRepayRow = await DB.prepare(`
    SELECT COALESCE(SUM(amount_principal), 0) as prepay_prin, COALESCE(SUM(amount_interest + amount_penalty), 0) as prepay_int_fee
    FROM loan_payments
    WHERE payment_date LIKE ?
  `).bind(`${cycle}-%`).first();

  const cycleNewLoansRow = await DB.prepare(`
    SELECT COALESCE(SUM(principal_amount), 0) as issued_sum
    FROM loans
    WHERE start_date LIKE ?
  `).bind(`${cycle}-%`).first();

  const cycleTotalCollection = cycleSavingPaid + cyclePrinPaid + cycleIntPaid + cyclePenPaid + cycleAbsPaid
    + Number(cycleLoanRepayRow?.prepay_prin || 0) + Number(cycleLoanRepayRow?.prepay_int_fee || 0);
  const cycleNewLoansIssued = Number(cycleNewLoansRow?.issued_sum || 0);
  const openingCashBalance = cashInHand - cycleTotalCollection + cycleNewLoansIssued;

  let pendingPaymentRequests = [];
  try {
    const prQ = await DB.prepare(`
      SELECT pr.*, m.name as member_name, m.email as member_email
      FROM payment_requests pr
      JOIN members m ON pr.member_id = m.id
      WHERE pr.status = 'PENDING_VERIFICATION'
      ORDER BY pr.id DESC
    `).all();
    pendingPaymentRequests = prQ.results || [];
  } catch (_) {}

  return {
    cycle,
    cycleDate,
    asOfDate: asOf,
    meetingDateForCycle: getMeetingDateForCycle(settings, cycle),
    settings,
    pendingPaymentRequests,
    tallySummary: {
      cycleSavingPaid,
      cyclePrinPaid,
      cycleLoanRepayPaid: Number(cycleLoanRepayRow?.prepay_prin || 0),
      cycleIntPaid: cycleIntPaid + Number(cycleLoanRepayRow?.prepay_int_fee || 0),
      cyclePenPaid,
      cycleAbsPaid,
      cycleTotalCollection,
      openingCashBalance,
      grossAvailableCash: openingCashBalance + cycleTotalCollection,
      cycleNewLoansIssued,
      closingCashBalance: openingCashBalance + cycleTotalCollection - cycleNewLoansIssued,
    },
    rateSchedules: rateSchedules.results,
    activeRulesForCycle,
    summary: {
      totalCollectedToday,
      totalMemberSavings,
      totalInterestEarned,
      totalPenaltiesEarned,
      earnedIncome,
      totalGroupNetWorth,
      activeLoansPrincipal,
      cashInHand,
      totalExitedPayouts: exitTotals.total_exited_payouts,
      activeMembersCount: members.results.length,
      exitedMembersCount: exitedMembers.results.length,
      pendingApprovalsCount: members.results.filter(m => m.is_approved === 0).length,
    },
    members: members.results,
    exitedMembers: exitedMembers.results,
    loans: loans.results,
    ledger: ledgerWithPendingInfo,
    equityBreakdown,
    recentPayments: recentPayments.results,
    exitHistory: exitHistory.results,
  };
}

async function calculateFinalSettlement(DB, mode) {
  const data = await getDashboardData(DB, getCurrentCycle());
  return {
    mode,
    totalGroupNetWorth: data.summary.totalGroupNetWorth,
    totalProfit: data.summary.earnedIncome,
    cashInHand: data.summary.cashInHand,
    payouts: data.equityBreakdown,
  };
}

async function sendMonthlyEmails(env, cycle) {
  if (!env.RESEND_API_KEY) {
    return { success: false, error: "RESEND_API_KEY secret not configured in Cloudflare" };
  }
  const data = await getDashboardData(env.DB, cycle);
  let sentCount = 0;

  for (const row of data.ledger) {
    const totalDue = row.saving_due + row.loan_principal_due + row.loan_interest_due + row.late_penalty_due + row.absence_fine_due;
    const totalPaid = row.saving_paid + row.loan_principal_paid + row.loan_interest_paid + row.late_penalty_paid + row.absence_fine_paid;
    const balance = totalDue - totalPaid;

    if (balance <= 0 || !row.member_email) continue;

    const htmlBody = `
      <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px;">
        <h2 style="color: #0f172a; margin-top: 0;">${data.settings.group_name}</h2>
        <p>Hello <strong>${row.member_name}</strong>,</p>
        <p>Here is your monthly contribution & loan statement for <strong>${cycle}</strong>:</p>
        <table style="width: 100%; border-collapse: collapse; margin: 16px 0;">
          <tr style="background: #f8fafc;"><td style="padding: 8px; border: 1px solid #cbd5e1;">Monthly Savings</td><td style="padding: 8px; border: 1px solid #cbd5e1; text-align: right;">₹${row.saving_due}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #cbd5e1;">Loan Principal / EMI</td><td style="padding: 8px; border: 1px solid #cbd5e1; text-align: right;">₹${row.loan_principal_due}</td></tr>
          <tr style="background: #f8fafc;"><td style="padding: 8px; border: 1px solid #cbd5e1;">Loan Interest ${row.applied_interest_rate_info ? `(${row.applied_interest_rate_info})` : ""}</td><td style="padding: 8px; border: 1px solid #cbd5e1; text-align: right;">₹${row.loan_interest_due}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #cbd5e1;">Late Interest Penalty (${row.applied_penalty_pct || data.activeRulesForCycle.LATE_INT_PENALTY}%)</td><td style="padding: 8px; border: 1px solid #cbd5e1; text-align: right;">₹${row.late_penalty_due}</td></tr>
          <tr style="background: #f8fafc;"><td style="padding: 8px; border: 1px solid #cbd5e1;">Meeting Absence Fine</td><td style="padding: 8px; border: 1px solid #cbd5e1; text-align: right;">₹${row.absence_fine_due}</td></tr>
          <tr style="background: #ecfdf5; font-weight: bold;"><td style="padding: 10px; border: 1px solid #cbd5e1;">Net Payable This Month</td><td style="padding: 10px; border: 1px solid #cbd5e1; text-align: right; color: #047857;">₹${balance}</td></tr>
        </table>
      </div>
    `;

    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: env.SENDER_EMAIL || "onboarding@resend.dev",
        to: [row.member_email],
        subject: `[${cycle}] Monthly Savings & Loan Due: ₹${balance}`,
        html: htmlBody,
      }),
    });

    if (res.ok) sentCount++;
  }

  return { success: true, emails_sent: sentCount };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// ============================================================================
// RESPONSIVE WEB UI (Tailwind CSS with Google OAuth, Multi-Member Select & Collect)
// ============================================================================
const HTML_UI = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Pragati Ledger — Group Financial System</title>
  <link rel="stylesheet" href="/styles.css" />
  <!-- Google Identity Services -->
  <script src="https://accounts.google.com/gsi/client" async defer></script>
  <!-- Razorpay Checkout -->
  <script src="https://checkout.razorpay.com/v1/checkout.js" async defer></script>
  <!-- SheetJS for Excel (.xlsx/.xls) Import & Export -->
  <script src="https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js" async defer></script>
</head>
<body class="bg-slate-50 text-slate-800 font-sans pb-16">

  <!-- AUTH MODAL: Google OAuth + Admin PIN -->
  <div id="authModal" class="fixed inset-0 bg-slate-900/90 flex items-center justify-center z-50 p-4">
    <div class="bg-white rounded-3xl shadow-2xl max-w-md w-full p-6 text-center border border-slate-100">
      <div class="w-14 h-14 bg-emerald-100 text-emerald-800 rounded-2xl flex items-center justify-center mx-auto mb-3 shadow-inner">
        <svg class="w-7 h-7" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
      </div>

      <div class="flex justify-center mb-2">
        <span id="authModeBadge" class="text-[10px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-indigo-100 text-indigo-800">Member Portal</span>
      </div>
      <h2 id="authTitle" class="text-xl font-black text-slate-900 mb-1">Pragati Ledger</h2>
      <p id="authSubtitle" class="text-xs text-slate-500 mb-5">Sign in with your approved Google account</p>

      <!-- Google Sign-In Official Button Container -->
      <div id="googleAuthSection" class="mb-4">
        <!-- Rendered dynamically by Google GIS when client_id is present -->
        <div id="googleBtnWrapper" class="flex justify-center min-h-[44px]"></div>

        <!-- Banner shown when Google Client ID is NOT configured yet -->
        <div id="googleNotConfiguredMsg" class="hidden p-3.5 bg-amber-50 border border-amber-200 rounded-2xl text-left space-y-2">
          <div class="flex items-start gap-2 text-amber-900 text-xs">
            <span class="text-base leading-none">⚙️</span>
            <div>
              <b class="font-bold text-amber-950">Google OAuth Client ID Not Set</b>
              <p class="text-[11px] text-amber-800 mt-0.5 leading-relaxed">
                Google Sign-In requires a valid Client ID. Please contact the Club Administrator if unavailable.
              </p>
            </div>
          </div>
          <div id="googleConfigBtnRow" class="hidden flex items-center gap-2 pt-1 border-t border-amber-200/60">
            <button type="button" onclick="openGoogleConfigModal()" class="text-xs bg-amber-700 hover:bg-amber-800 text-white font-bold px-3 py-1.5 rounded-lg shadow-sm transition">
              ⚙️ Configure Client ID
            </button>
            <span class="text-[11px] text-amber-700">Admin configuration</span>
          </div>
        </div>
      </div>

      <!-- Admin Password Login Section (Only visible on /admin or ?login=admin) -->
      <div id="adminLoginSection" class="hidden">
        <div class="relative my-4">
          <div class="absolute inset-0 flex items-center"><div class="w-full border-t border-slate-200"></div></div>
          <div class="relative flex justify-center text-xs uppercase"><span class="bg-white px-2 text-slate-400 font-semibold">Or Admin Password Login</span></div>
        </div>

        <div class="space-y-2 text-left">
          <label class="block text-xs font-semibold text-slate-600">Admin Password</label>
          <div class="flex gap-2">
            <input id="pinInput" type="password" placeholder="Enter Admin Password" class="w-full text-sm border border-slate-300 rounded-xl px-3 py-2 focus:outline-none focus:ring-2 focus:ring-emerald-600" onkeydown="if(event.key==='Enter')loginWithPin()" />
            <button onclick="loginWithPin()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-4 py-2 rounded-xl shadow transition shrink-0">Unlock</button>
          </div>
        </div>
      </div>

      <p id="authErr" class="text-red-600 text-xs mt-3 hidden font-medium"></p>

      <!-- Separate Member / Admin Login Links -->
      <div id="memberLoginFooter" class="mt-5 pt-4 border-t border-slate-100 text-xs text-slate-500 flex items-center justify-center gap-1.5">
        <span>Club Administrator?</span>
        <a href="/admin" onclick="event.preventDefault(); setLoginMode('admin')" class="text-emerald-700 hover:text-emerald-800 font-bold hover:underline">
          Admin Login &rarr;
        </a>
      </div>
      <div id="adminLoginFooter" class="hidden mt-5 pt-4 border-t border-slate-100 text-xs text-slate-500 flex items-center justify-center">
        <a href="/" onclick="event.preventDefault(); setLoginMode('member')" class="text-indigo-700 hover:text-indigo-800 font-bold hover:underline">
          &larr; Back to Member Login
        </a>
      </div>
    </div>
  </div>

  <!-- MODAL: Quick Configure Google OAuth Client ID -->
  <div id="setGoogleClientModal" class="fixed inset-0 bg-slate-900/80 hidden items-center justify-center z-50 p-4">
    <div class="bg-white rounded-3xl max-w-md w-full p-6 shadow-2xl text-left border border-slate-100">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-base text-slate-900">Configure Google OAuth Client ID</h3>
          <p class="text-xs text-slate-500">Enable one-click Google Sign-In for members</p>
        </div>
        <button onclick="closeGoogleConfigModal()" class="text-slate-400 hover:text-slate-600 text-xl font-bold leading-none">&times;</button>
      </div>
      <div class="p-3 bg-slate-50 rounded-xl text-xs text-slate-600 mb-4 leading-relaxed border border-slate-200">
        1. Open <a href="https://console.cloud.google.com/apis/credentials" target="_blank" class="text-indigo-600 font-bold underline">Google Cloud Credentials</a>.<br/>
        2. Create a <b>Web Application</b> OAuth 2.0 Client ID.<br/>
        3. Add <code class="bg-white px-1 py-0.5 rounded border font-mono text-[11px] text-emerald-800">http://localhost:8788</code> and <code class="bg-white px-1 py-0.5 rounded border font-mono text-[11px] text-emerald-800">http://127.0.0.1:8788</code> to <b>Authorized JavaScript origins</b>.
      </div>
      <div class="space-y-3 text-xs">
        <div>
          <label class="block font-semibold text-slate-700 mb-1">Google OAuth Client ID</label>
          <input id="quickGoogleClientId" placeholder="e.g. 123456789-abcdef.apps.googleusercontent.com" class="w-full border rounded-xl p-2.5 font-mono text-xs focus:ring-2 focus:ring-emerald-600 outline-none" />
        </div>
        <div>
          <label class="block font-semibold text-slate-700 mb-1">Admin Password</label>
          <input id="quickGoogleAdminPin" type="password" placeholder="Enter Admin Password" class="w-full border rounded-xl p-2.5 text-xs focus:ring-2 focus:ring-emerald-600 outline-none" />
        </div>
        <p id="quickGoogleErr" class="text-red-600 text-xs hidden font-medium"></p>
      </div>
      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeGoogleConfigModal()" class="px-3.5 py-2 text-xs text-slate-600 hover:bg-slate-100 rounded-xl font-medium">Cancel</button>
        <button onclick="saveQuickGoogleClientId()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-4 py-2 rounded-xl shadow transition">
          Save & Enable Google Sign-In
        </button>
      </div>
    </div>
  </div>

  <!-- PENDING APPROVAL MODAL -->
  <div id="pendingApprovalModal" class="fixed inset-0 bg-slate-900/95 hidden items-center justify-center z-50 p-4">
    <div class="bg-white rounded-3xl shadow-2xl max-w-sm w-full p-6 text-center border">
      <div class="w-14 h-14 bg-amber-100 text-amber-700 rounded-2xl flex items-center justify-center mx-auto mb-3">
        <svg class="w-7 h-7" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
      </div>
      <h3 class="text-lg font-bold text-slate-900 mb-1">Access Pending Approval</h3>
      <p id="pendingEmailLabel" class="text-xs font-semibold text-indigo-700 mb-2"></p>
      <p class="text-xs text-slate-500 mb-5 leading-relaxed">
        Your Google account is registered, but requires approval from the Group Administrator before you can view financial records. Please notify the club admin.
      </p>
      <div class="space-y-2">
        <button onclick="checkApprovalStatus()" class="w-full bg-emerald-600 hover:bg-emerald-700 text-white font-bold py-2.5 rounded-xl text-xs shadow">
          Check Approval Status
        </button>
        <button onclick="logout()" class="w-full bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold py-2 rounded-xl text-xs">
          Sign Out
        </button>
      </div>
    </div>
  </div>

  <!-- TOP NAVBAR -->
  <header class="bg-emerald-800 text-white shadow-md sticky top-0 z-30">
    <div class="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 id="groupTitle" class="font-extrabold text-lg leading-tight">Pragati Ledger</h1>
        <div class="flex items-center gap-2 mt-0.5">
          <span id="userRoleBadge" class="text-[10px] bg-emerald-950 text-emerald-200 px-2 py-0.5 rounded font-bold uppercase tracking-wider">Admin</span>
          <span id="userNameLabel" class="text-xs text-emerald-100 font-medium"></span>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <input type="hidden" id="cyclePicker" />
        <div id="cyclePickerContainer" class="relative flex items-center bg-emerald-950 rounded-xl border border-emerald-600/80 shadow-inner">
          <button type="button" onclick="shiftCycle(-1)" title="Previous Month" class="px-2 py-1.5 text-emerald-200 hover:text-white hover:bg-emerald-900 rounded-l-xl text-xs font-bold transition">
            &lsaquo;
          </button>
          <button type="button" onclick="toggleCyclePopover()" class="px-2.5 py-1.5 text-white text-xs font-bold flex items-center gap-1.5 hover:bg-emerald-900 transition">
            <span id="cyclePickerLabel">Jan 2027</span>
            <svg class="w-3.5 h-3.5 text-emerald-300" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
            </svg>
          </button>
          <button type="button" onclick="shiftCycle(1)" title="Next Month" class="px-2 py-1.5 text-emerald-200 hover:text-white hover:bg-emerald-900 rounded-r-xl text-xs font-bold transition">
            &rsaquo;
          </button>

          <!-- Month/Year Quick Grid Popover -->
          <div id="cyclePopover" class="hidden absolute right-0 top-full mt-2 w-64 bg-white text-slate-800 rounded-2xl shadow-2xl border border-slate-200 p-3 z-50">
            <div class="flex items-center justify-between mb-2.5 pb-2 border-b border-slate-100">
              <button type="button" onclick="changePopoverYear(-1)" class="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-xs">&lsaquo;</button>
              <span id="cyclePopoverYear" class="font-black text-sm text-slate-900">2027</span>
              <button type="button" onclick="changePopoverYear(1)" class="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-xs">&rsaquo;</button>
            </div>
            <div id="cyclePopoverMonths" class="grid grid-cols-3 gap-1.5 text-xs"></div>
            <div class="mt-2.5 pt-2 border-t border-slate-100 flex justify-between items-center text-[11px]">
              <button type="button" onclick="jumpToStartOrCurrentCycle('START')" class="text-emerald-700 hover:underline font-bold">Start Month</button>
              <button type="button" onclick="jumpToStartOrCurrentCycle('TODAY')" class="text-indigo-700 hover:underline font-bold">This Month</button>
            </div>
          </div>
        </div>
        <button id="btnEmailAlerts" onclick="sendEmails()" class="bg-amber-400 hover:bg-amber-500 text-slate-950 font-bold text-xs px-3 py-1.5 rounded-lg shadow transition">
          Email Alerts
        </button>
        <button onclick="logout()" class="bg-emerald-900 hover:bg-emerald-950 text-emerald-200 text-xs px-2.5 py-1.5 rounded-lg font-medium">
          Sign Out
        </button>
      </div>
    </div>

    <!-- Navigation Tabs (Grouped, Zero Horizontal Scrollbar) -->
    <nav id="adminNav" class="bg-emerald-900/80 border-t border-emerald-700">
      <div id="adminNavInner" class="max-w-7xl mx-auto px-4 flex flex-wrap items-center gap-1 text-xs sm:text-sm font-medium">
        <button onclick="switchTab('ledger')" id="tab-ledger" class="tab-btn px-3.5 py-2.5 border-b-2 border-white text-white whitespace-nowrap">Monthly Collection</button>
        <button onclick="switchTab('loans')" id="tab-loans" class="tab-btn px-3.5 py-2.5 border-b-2 border-transparent text-emerald-200 hover:text-white whitespace-nowrap">Loans &amp; Prepay</button>
        <button onclick="switchTab('members')" id="tab-members" class="tab-btn px-3.5 py-2.5 border-b-2 border-transparent text-emerald-200 hover:text-white whitespace-nowrap">
          Members <span id="pendingBadgeCount" class="hidden ml-1 bg-amber-400 text-slate-950 text-[10px] font-black px-1.5 py-0.2 rounded-full">0</span>
        </button>

        <!-- Grouped Dropdown: Accounts & Tally -->
        <div class="relative">
          <button type="button" onclick="toggleNavDropdown('navDropAccounts')" id="tab-group-accounts" class="tab-btn px-3.5 py-2.5 border-b-2 border-transparent text-emerald-200 hover:text-white whitespace-nowrap flex items-center gap-1">
            <span>Accounts &amp; Tally</span>
            <span class="text-[10px] opacity-80">&#9662;</span>
          </button>
          <div id="navDropAccounts" class="nav-dropdown hidden absolute left-0 top-full mt-0.5 w-56 bg-white text-slate-800 rounded-xl shadow-2xl border border-slate-200 py-1.5 z-50 text-xs font-semibold">
            <button onclick="switchTab('equity')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800 flex items-center justify-between">
              <span>Corpus &amp; Member Equity</span>
            </button>
            <button onclick="switchTab('settlement')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800 flex items-center justify-between">
              <span>Group Closure Sheet</span>
            </button>
            <button onclick="switchTab('import')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800 flex items-center justify-between">
              <span>Import &amp; Cash Tally (Excel)</span>
            </button>
          </div>
        </div>

        <!-- Grouped Dropdown: Admin & Config -->
        <div class="relative">
          <button type="button" onclick="toggleNavDropdown('navDropAdmin')" id="tab-group-admin" class="tab-btn px-3.5 py-2.5 border-b-2 border-transparent text-emerald-200 hover:text-white whitespace-nowrap flex items-center gap-1">
            <span>Admin &amp; Config</span>
            <span class="text-[10px] opacity-80">&#9662;</span>
          </button>
          <div id="navDropAdmin" class="nav-dropdown hidden absolute left-0 top-full mt-0.5 w-52 bg-white text-slate-800 rounded-xl shadow-2xl border border-slate-200 py-1.5 z-50 text-xs font-semibold">
            <button onclick="switchTab('settings')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800">
              Rules &amp; Config
            </button>
            <button onclick="switchTab('simulate')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800">
              🧪 Simulate &amp; Test
            </button>
            <button onclick="switchTab('audit')" class="w-full text-left px-4 py-2 hover:bg-emerald-50 hover:text-emerald-800">
              Audit Trail
            </button>
          </div>
        </div>
      </div>
    </nav>
  </header>

  <!-- ==================================================================== -->
  <!-- MEMBER PORTAL (DEDICATED VIEW FOR LOGGED IN CLUB MEMBERS) -->
  <!-- ==================================================================== -->
  <main id="memberPortalView" class="max-w-5xl mx-auto px-4 mt-6 hidden space-y-6">
    <div class="bg-indigo-50 border border-indigo-200 rounded-2xl p-4 flex items-center justify-between gap-3 text-xs text-indigo-950">
      <div class="flex items-center gap-2.5">
        <span class="text-lg">🔒</span>
        <div>
          <span class="font-bold">Member Read-Only Access:</span>
          <span>You are viewing your personal financial statements. Prepayments, foreclosures, and member exits must be requested with the Club Administrator.</span>
        </div>
      </div>
      <span class="bg-indigo-100 text-indigo-800 font-bold px-2 py-1 rounded text-[11px] whitespace-nowrap">Member Portal</span>
    </div>

    <!-- Personal Overview KPI Cards -->
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3.5">
      <div class="bg-white p-4 rounded-2xl border shadow-sm">
        <p class="text-[11px] font-bold uppercase tracking-wider text-slate-500">My Total Savings</p>
        <p id="memKpiSavings" class="text-2xl font-black text-slate-900 mt-1">₹0</p>
        <p id="memKpiSavingsSub" class="text-[11px] text-slate-400 mt-0.5">Historical: ₹0</p>
      </div>

      <div class="bg-white p-4 rounded-2xl border shadow-sm">
        <p class="text-[11px] font-bold uppercase tracking-wider text-slate-500">My Borrowing Cap (200%)</p>
        <p id="memKpiBorrowCap" class="text-2xl font-black text-emerald-700 mt-1">₹0</p>
        <p class="text-[11px] text-emerald-600/80 mt-0.5">200% of accumulated savings</p>
      </div>

      <div class="bg-white p-4 rounded-2xl border shadow-sm">
        <p class="text-[11px] font-bold uppercase tracking-wider text-slate-500">My Active Loans</p>
        <p id="memKpiLoans" class="text-2xl font-black text-amber-600 mt-1">₹0</p>
        <p id="memKpiLoansCount" class="text-[11px] text-amber-700/80 mt-0.5">0 Active Loans</p>
      </div>

      <div class="bg-white p-4 rounded-2xl border shadow-sm">
        <p class="text-[11px] font-bold uppercase tracking-wider text-slate-500">My Group Profit Share</p>
        <p id="memKpiProfit" class="text-2xl font-black text-indigo-700 mt-1">₹0</p>
        <p class="text-[11px] text-slate-400 mt-0.5">Share of interest & fines</p>
      </div>
    </div>

    <!-- This Month's Demand Card (Enhanced with Detailed Breakup & Tabular Pending Dues) -->
    <div class="bg-white rounded-2xl border shadow-sm p-5 space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 class="font-bold text-base text-slate-900">My Current Monthly Contribution &amp; Dues</h3>
          <p class="text-xs text-slate-500">
            Cycle <span id="memDemandCycle" class="font-bold text-slate-800"></span>
            &bull; Meeting Due Date: <span id="memMeetingDateLabel" class="font-bold text-emerald-800">15th</span>
          </p>
        </div>
        <div class="flex items-center gap-2">
          <span id="memDueStatus" class="text-xs font-bold px-2.5 py-1 rounded-full bg-amber-100 text-amber-800">PENDING</span>
          <button id="btnMemberPayOnline" onclick="openMemberPayModal()" class="hidden bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-3.5 py-1.5 rounded-xl shadow-sm transition">
            💳 Pay / Submit Ref ID
          </button>
          <button onclick="toggleMemberDuesDetails()" id="btnToggleMemDetails" class="bg-indigo-600 hover:bg-indigo-700 text-white font-bold text-xs px-3.5 py-1.5 rounded-xl shadow-sm transition">
            📊 View Detailed Breakup
          </button>
        </div>
      </div>

      <div id="memOfflineNotice" class="bg-slate-100 border border-slate-200 rounded-xl px-3.5 py-2 text-xs text-slate-700 flex items-center gap-2">
        <span>💵</span>
        <span><b>Offline Collection Mode:</b> Online payment gateway is not enabled yet. Please pay offline to the Club Administrator, who will mark your payment entry as completed.</span>
      </div>

      <div id="memDemandBreakdown" class="p-4 bg-slate-50 rounded-xl border grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-sm">
        <div>
          <span class="text-[11px] text-slate-500 block">Monthly Savings</span>
          <b id="memDueSav" class="text-slate-900">₹0</b>
          <span id="memPaidSavSub" class="text-[10px] text-slate-400 block">Paid: ₹0</span>
        </div>
        <div>
          <span class="text-[11px] text-slate-500 block">EMI / Loan Prin.</span>
          <b id="memDuePrin" class="text-slate-900">₹0</b>
          <span id="memPaidPrinSub" class="text-[10px] text-slate-400 block">Paid: ₹0</span>
        </div>
        <div>
          <span class="text-[11px] text-slate-500 block">Loan Interest</span>
          <b id="memDueInt" class="text-slate-900">₹0</b>
          <span id="memPaidIntSub" class="text-[10px] text-slate-400 block">Paid: ₹0</span>
        </div>
        <div>
          <span class="text-[11px] text-slate-500 block">Late Fines &amp; Pen.</span>
          <b id="memDuePen" class="text-amber-700">₹0</b>
          <span id="memPaidPenSub" class="text-[10px] text-slate-400 block">Paid: ₹0</span>
        </div>
        <div>
          <span class="text-[11px] text-slate-500 block">Attendance / A.F.</span>
          <b id="memDueAtt" class="text-emerald-700">Present (₹0)</b>
          <span id="memPaidAbsSub" class="text-[10px] text-slate-400 block">Paid: ₹0</span>
        </div>
        <div class="bg-white p-2 rounded-lg border border-emerald-200">
          <span class="text-[11px] text-emerald-800 font-semibold block">Net Balance Due</span>
          <b id="memNetBalanceDue" class="text-base font-black text-emerald-800">₹0</b>
        </div>
      </div>

      <!-- EXPANDABLE TABULAR DETAILED BREAKUP -->
      <div id="memDetailedBreakupPanel" class="hidden space-y-5 pt-2 border-t border-slate-200">
        <!-- 1. Current Cycle Itemized Breakup Table -->
        <div>
          <h4 class="font-bold text-xs uppercase tracking-wider text-slate-700 mb-2">1. Current Cycle Itemized Dues &amp; Fine Breakdown</h4>
          <div class="overflow-x-auto border rounded-xl">
            <table class="w-full text-xs text-left">
              <thead class="bg-slate-100 text-slate-600 uppercase font-semibold">
                <tr>
                  <th class="px-3 py-2">Category / Item</th>
                  <th class="px-3 py-2 text-right">Due (₹)</th>
                  <th class="px-3 py-2 text-right">Paid (₹)</th>
                  <th class="px-3 py-2 text-right">Balance (₹)</th>
                  <th class="px-3 py-2">Calculation &amp; Notes</th>
                </tr>
              </thead>
              <tbody id="memItemizedBody" class="divide-y divide-slate-200"></tbody>
            </table>
          </div>
        </div>

        <!-- 2. Pending-Months Fine Calculation Breakdown (if any) -->
        <div id="memPendingFineCalcWrap" class="hidden">
          <h4 class="font-bold text-xs uppercase tracking-wider text-amber-800 mb-2">2. Late Payment Fine Calculation (By Month)</h4>
          <div class="overflow-x-auto border border-amber-200 rounded-xl">
            <table class="w-full text-xs text-left">
              <thead class="bg-amber-50 text-amber-900 uppercase font-semibold">
                <tr>
                  <th class="px-3 py-2">Month</th>
                  <th class="px-3 py-2">Due Date</th>
                  <th class="px-3 py-2 text-right">Pending Savings</th>
                  <th class="px-3 py-2 text-right">Savings Fine</th>
                  <th class="px-3 py-2 text-right">Pending EMI/Loan</th>
                  <th class="px-3 py-2 text-right">Loan Fine</th>
                  <th class="px-3 py-2 text-right">Total Fine</th>
                </tr>
              </thead>
              <tbody id="memPendingFineCalcBody" class="divide-y divide-amber-100"></tbody>
            </table>
          </div>
        </div>

        <!-- 3. All Pending & Monthly Ledger Statement Table -->
        <div>
          <h4 class="font-bold text-xs uppercase tracking-wider text-slate-700 mb-2">3. Monthly Pending Dues &amp; Payment History (All Months)</h4>
          <div class="overflow-x-auto border rounded-xl">
            <table class="w-full text-xs text-left">
              <thead class="bg-slate-100 text-slate-600 uppercase font-semibold">
                <tr>
                  <th class="px-3 py-2">Cycle</th>
                  <th class="px-2 py-2 text-center">Attendance</th>
                  <th class="px-2 py-2 text-right">Savings (Due/Paid)</th>
                  <th class="px-2 py-2 text-right">EMI/Prin (Due/Paid)</th>
                  <th class="px-2 py-2 text-right">Interest (Due/Paid)</th>
                  <th class="px-2 py-2 text-right">Late Fine (Due/Paid)</th>
                  <th class="px-2 py-2 text-right">A/F (Due/Paid)</th>
                  <th class="px-3 py-2 text-right">Balance Due</th>
                  <th class="px-3 py-2 text-center">Status</th>
                </tr>
              </thead>
              <tbody id="memAllMonthsBody" class="divide-y divide-slate-200"></tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

    <!-- My Active Loans -->
    <div class="bg-white rounded-2xl border shadow-sm overflow-hidden">
      <div class="p-4 border-b bg-slate-50 flex justify-between items-center">
        <div>
          <h3 class="font-bold text-base text-slate-900">My Loan Details</h3>
          <p class="text-xs text-slate-500">Maximum 1 loan per category allowed (1 EMI + 1 Flex).</p>
        </div>
        <span id="memLoanCountBadge" class="text-xs bg-slate-200 text-slate-700 px-2 py-0.5 rounded font-bold">0 Loans</span>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-sm text-left">
          <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
            <tr>
              <th class="px-4 py-2.5">Category</th>
              <th class="px-3 py-2.5">Sanction Date</th>
              <th class="px-3 py-2.5 text-right">Sanctioned Amount</th>
              <th class="px-3 py-2.5 text-right">Outstanding Balance</th>
              <th class="px-3 py-2.5 text-right">Monthly Installment</th>
              <th class="px-3 py-2.5 text-right">Interest Rate</th>
              <th class="px-4 py-2.5 text-center">Status</th>
            </tr>
          </thead>
          <tbody id="memLoansBody" class="divide-y divide-slate-200"></tbody>
        </table>
      </div>
    </div>

    <!-- My Submitted Payment Requests (Visible when Razorpay / Online mode is configured) -->
    <div id="memPaymentRequestsCard" class="hidden bg-white rounded-2xl border shadow-sm overflow-hidden">
      <div class="p-4 border-b bg-slate-50 flex justify-between items-center">
        <div>
          <h3 class="font-bold text-base text-slate-900">My Payment Submissions &amp; Verification Status</h3>
          <p class="text-xs text-slate-500">Track Cash, PhonePe, UPI, or Razorpay payments submitted for Admin approval.</p>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left">
          <thead class="bg-slate-100 text-slate-600 uppercase font-semibold">
            <tr>
              <th class="px-4 py-2.5">Cycle</th>
              <th class="px-3 py-2.5">Mode</th>
              <th class="px-3 py-2.5">Reference / Txn ID</th>
              <th class="px-3 py-2.5 text-right">Amount (₹)</th>
              <th class="px-3 py-2.5 text-center">Status</th>
              <th class="px-4 py-2.5">Admin Review Notes</th>
            </tr>
          </thead>
          <tbody id="memPaymentRequestsBody" class="divide-y divide-slate-200">
            <tr><td colspan="6" class="px-4 py-3 text-center text-slate-400">No payment submissions yet.</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Read-Only Transparent Club Overview -->
    <div class="bg-white rounded-2xl border shadow-sm p-5">
      <h3 class="font-bold text-sm text-slate-900 mb-1">Club Financial Health Overview (Transparent Audit)</h3>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mt-3 text-xs">
        <div class="p-3 bg-slate-50 rounded-xl border">
          <span class="text-slate-500 block">Total Pool Collected</span>
          <b id="memClubCollected" class="text-sm font-bold text-slate-900">₹0</b>
        </div>
        <div class="p-3 bg-slate-50 rounded-xl border">
          <span class="text-slate-500 block">Club Liquid Cash in Hand</span>
          <b id="memClubCash" class="text-sm font-bold text-emerald-700">₹0</b>
        </div>
        <div class="p-3 bg-slate-50 rounded-xl border">
          <span class="text-slate-500 block">Total Deployed in Loans</span>
          <b id="memClubLoans" class="text-sm font-bold text-amber-700">₹0</b>
        </div>
        <div class="p-3 bg-slate-50 rounded-xl border">
          <span class="text-slate-500 block">Active Members Count</span>
          <b id="memClubMembers" class="text-sm font-bold text-slate-900">12 Members</b>
        </div>
      </div>
    </div>
  </main>

  <!-- ==================================================================== -->
  <!-- ADMIN MAIN CONTAINER (ONLY ACCESSIBLE TO CLUB ADMINISTRATOR) -->
  <!-- ==================================================================== -->
  <main id="adminMainView" class="max-w-7xl mx-auto px-4 mt-5 hidden">
    <!-- Prominent Alert Banner for Pending Member Google OAuth Requests -->
    <div id="pendingAlertBanner" class="hidden p-4 bg-amber-50 border-2 border-amber-300 rounded-2xl shadow-sm space-y-3 mb-5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2.5">
          <span class="text-2xl animate-bounce">🔔</span>
          <div>
            <h3 class="font-bold text-sm text-amber-950 flex items-center gap-2">
              New Member Google Access Requests Pending Approval
              <span id="pendingAlertBadge" class="bg-amber-400 text-slate-950 font-black text-[11px] px-2 py-0.5 rounded-full">0 Pending</span>
            </h3>
            <p class="text-xs text-amber-800 mt-0.5">The following users tried to log in with their Google accounts. Click <b>Approve</b> to grant them access, or <b>Reject</b> to dismiss.</p>
          </div>
        </div>
        <button onclick="switchTab('members')" class="text-xs bg-amber-200 hover:bg-amber-300 text-amber-950 font-bold px-3 py-1.5 rounded-xl border border-amber-400 shadow-sm transition">
          View in Members Tab &rarr;
        </button>
      </div>
      <div id="pendingAlertList" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-2 border-t border-amber-200/80"></div>
    </div>

    <!-- Active Cycle Rate Banner -->
    <div id="activeCycleBanner" class="bg-emerald-50 border border-emerald-200 rounded-2xl px-4 py-2.5 mb-5 flex flex-wrap items-center justify-between gap-2 text-xs text-emerald-900">
      <div>
        <span class="font-bold">Active Rules for Cycle <span id="bannerCycle"></span>:</span>
        <span id="bannerRulesText" class="ml-1 font-medium">Loading...</span>
      </div>
      <button onclick="recalculateCycle()" class="bg-white border border-emerald-300 hover:bg-emerald-100 text-emerald-800 font-semibold px-2.5 py-1 rounded shadow-sm">
        Recalculate Pending Demands
      </button>
    </div>

    <!-- Admin KPI Summary Cards -->
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3.5 mb-6">
      <div class="bg-white p-4 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex justify-between items-start">
          <p class="text-xs text-slate-500 uppercase font-bold tracking-wide">Total Collected To Date</p>
          <span class="text-[10px] bg-slate-100 text-slate-600 px-1.5 py-0.5 rounded font-semibold">Gross Pool</span>
        </div>
        <p id="kpiTotalCollected" class="text-2xl font-black text-slate-900 mt-1">₹0</p>
        <p id="kpiCollectedSub" class="text-[11px] text-slate-400 mt-0.5">Savings: ₹0 • Income: ₹0</p>
      </div>

      <div class="bg-white p-4 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex justify-between items-start">
          <p class="text-xs text-slate-500 uppercase font-bold tracking-wide">Liquid Cash in Hand</p>
          <span class="text-[10px] bg-emerald-100 text-emerald-800 px-1.5 py-0.5 rounded font-semibold">Available</span>
        </div>
        <p id="kpiCash" class="text-2xl font-black text-emerald-700 mt-1">₹0</p>
        <p class="text-[11px] text-emerald-600/80 mt-0.5">Available to lend or payout</p>
      </div>

      <div class="bg-white p-4 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex justify-between items-start">
          <p class="text-xs text-slate-500 uppercase font-bold tracking-wide">Active Loans Out</p>
          <span class="text-[10px] bg-amber-100 text-amber-800 px-1.5 py-0.5 rounded font-semibold">Deployed</span>
        </div>
        <p id="kpiLoans" class="text-2xl font-black text-amber-600 mt-1">₹0</p>
        <p id="kpiLoansCount" class="text-[11px] text-amber-700/80 mt-0.5">0 Active Loans</p>
      </div>

      <div class="bg-white p-4 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex justify-between items-start">
          <p class="text-xs text-slate-500 uppercase font-bold tracking-wide">Net Profit / Fines</p>
          <span class="text-[10px] bg-indigo-100 text-indigo-800 px-1.5 py-0.5 rounded font-semibold">To Distribute</span>
        </div>
        <p id="kpiProfit" class="text-2xl font-black text-indigo-600 mt-1">₹0</p>
        <p id="kpiCorpusTotal" class="text-[11px] text-slate-400 mt-0.5">Net Worth: ₹0</p>
      </div>
    </div>

    <!-- TAB 1: MONTHLY LEDGER & ATTENDANCE (WITH MULTI-MEMBER BULK SELECT & COLLECT) -->
    <section id="view-ledger" class="tab-view">
      <!-- BULK ACTION BAR (Visible when 1 or more members are selected) -->
      <div id="bulkActionBar" class="hidden bg-emerald-50 border border-emerald-300 rounded-2xl px-5 py-3 mb-4 flex flex-wrap items-center justify-between gap-3 shadow-sm transition">
        <div class="flex items-center gap-3">
          <span class="bg-emerald-700 text-white text-xs font-bold px-3 py-1 rounded-full shadow-sm">
            <span id="bulkSelectedCount">0</span> Members Selected
          </span>
          <span class="text-xs text-slate-700">
            Total Dues for Selected: <b id="bulkSelectedTotalDue" class="text-emerald-800 text-sm font-black">₹0</b>
          </span>
        </div>
        <div class="flex items-center gap-2">
          <button onclick="openBulkCollectModal()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-4 py-2 rounded-xl shadow transition flex items-center gap-1.5">
            <span>💰 Bulk Collect for Selected Members</span>
          </button>
          <button onclick="clearLedgerSelection()" class="bg-white hover:bg-slate-100 text-slate-700 font-semibold text-xs px-3.5 py-2 rounded-xl border shadow-sm">
            Clear Selection
          </button>
        </div>
      </div>

      <div class="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
        <div class="p-4 border-b border-slate-200 flex flex-wrap justify-between items-center gap-2 bg-slate-50/50">
          <div>
            <h2 class="font-bold text-base text-slate-900">Monthly Meeting Attendance & Collections</h2>
            <p class="text-xs text-slate-500">
              Select multiple members using the checkboxes on the left to <b>bulk collect monthly savings & dues in one click</b>.
            </p>
          </div>
          <div class="text-xs text-slate-500 font-medium flex flex-wrap items-center gap-2">
            <span>Cycle: <b id="ledgerCycleLabel" class="text-slate-800"></b></span>
            <span>&bull;</span>
            <span>Meeting Due Date: <b id="ledgerMeetingDateLabel" class="text-emerald-800">15th</b></span>
            <span>&bull;</span>
            <span>Monthly Savings: ₹<b id="labelSavingAmt" class="text-slate-800">1,000</b></span>
          </div>
        </div>

        <!-- ADMIN PAYMENT VERIFICATION QUEUE (PhonePe / Cash / UPI / Razorpay) -->
        <div id="pendingPaymentReqBanner" class="hidden bg-indigo-50 border-b border-indigo-200 p-4 space-y-2.5">
          <div class="flex items-center justify-between">
            <div class="flex items-center gap-2">
              <span class="bg-indigo-600 text-white text-[11px] font-bold px-2.5 py-0.5 rounded-full">
                💳 <span id="pendingPayReqCount">0</span> Payment(s) Awaiting Verification
              </span>
              <span class="text-xs text-indigo-900 font-semibold">Verify Reference ID / Cash receipt before approving into ledger</span>
            </div>
          </div>
          <div id="pendingPayReqList" class="grid grid-cols-1 md:grid-cols-2 gap-2.5"></div>
        </div>

        <!-- ATTENDANCE & FINE MONITORING SUMMARY -->
        <div class="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div class="flex flex-wrap items-center gap-3">
            <span class="inline-flex items-center gap-1.5 bg-emerald-100 text-emerald-900 px-2.5 py-1 rounded-full font-bold">
              ✅ Present: <span id="attPresentCount">0</span>
            </span>
            <span class="inline-flex items-center gap-1.5 bg-red-100 text-red-900 px-2.5 py-1 rounded-full font-bold">
              ❌ Absent: <span id="attAbsentCount">0</span>
            </span>
            <span class="text-slate-600">
              Absence Fines (Paid / Due): <b id="attAbsFineSummary" class="text-slate-900">₹0 / ₹0</b>
            </span>
            <span class="text-slate-600">
              Pending & Late Fines (Paid / Due): <b id="attLateFineSummary" class="text-amber-800">₹0 / ₹0</b>
            </span>
          </div>
          <span class="text-[11px] text-slate-500">Click Present/Absent pill on any row to toggle attendance & auto-apply absence fine</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-3 py-3 w-10 text-center">
                  <input type="checkbox" id="selectAllLedger" onchange="toggleSelectAllLedger(this.checked)" class="w-4 h-4 accent-emerald-600 rounded cursor-pointer" title="Select All Members" />
                </th>
                <th class="px-4 py-3">Member</th>
                <th class="px-3 py-3 text-center">Meeting Present</th>
                <th class="px-3 py-3 text-right">Savings Due/Paid</th>
                <th class="px-3 py-3 text-right">Loan Prin/EMI</th>
                <th class="px-3 py-3 text-right">Interest</th>
                <th class="px-3 py-3 text-right">Fines & Pen.</th>
                <th class="px-3 py-3 text-right">Balance Due</th>
                <th class="px-3 py-3 text-center">Status</th>
                <th class="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody id="ledgerBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 2: LOANS, PARTIAL PREPAYMENT & FORECLOSURE -->
    <section id="view-loans" class="tab-view hidden space-y-6">
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h2 class="font-bold text-base text-slate-900">Sanction Member Loan</h2>
            <p class="text-xs text-slate-500">
              Rules: <b>Max 1 loan per category</b> • <b>Loan &le; <span id="labelMaxSavingsPct">200</span>% of Member's Savings</b> • <b>Limited by Available Group Cash</b>.
            </p>
          </div>
          <div id="memberLoanQuotaBadge" class="text-xs bg-slate-100 text-slate-700 px-3 py-1.5 rounded-lg border font-medium">
            Select a member to check limit
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Member *</label>
            <select id="loanMember" onchange="onSelectedLoanMemberChange()" class="w-full border rounded-lg px-3 py-2 text-sm bg-white"></select>
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Loan Category *</label>
            <select id="loanType" onchange="onLoanTypeChange()" class="w-full border rounded-lg px-3 py-2 text-sm bg-white">
              <option value="EMI">Term EMI (Monthly Principal + Int.)</option>
              <option value="FLEX">Monthly Flex (Interest Only, Prin. Flexible)</option>
            </select>
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Loan Amount (₹) *</label>
            <input id="loanAmount" type="number" placeholder="e.g. 50000" oninput="validateLoanAmountInput()" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Sanction Date</label>
            <input id="loanStartDate" type="date" onchange="onLoanDateChange()" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <div class="flex items-center justify-between mb-1">
              <label class="block text-xs font-semibold text-slate-600">Interest Rate (<span id="loanRateUnit">% p.a.</span>)</label>
              <span class="text-[10px] bg-slate-200 text-slate-700 px-1.5 py-0.5 rounded font-bold">🔒 Config Locked</span>
            </div>
            <input id="loanRate" type="number" step="0.1" readonly class="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm bg-slate-100 text-slate-800 font-bold cursor-not-allowed select-none" title="Rate is strictly loaded from the configured Rate Schedule and cannot be manually overridden" />
          </div>
          <div id="tenureContainer">
            <label class="block text-xs font-semibold text-slate-600 mb-1">Tenure (Months)</label>
            <input id="loanTenure" type="number" value="12" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
        </div>

        <div class="mt-4 flex flex-wrap items-center justify-between gap-3 pt-3 border-t">
          <label class="flex items-center gap-2 text-xs text-slate-600">
            <input type="checkbox" id="loanDynamicRate" checked class="w-4 h-4 accent-emerald-600 rounded" />
            <span>Follow future effective-dated rate changes dynamically (uncheck to lock fixed rate)</span>
          </label>
          <button onclick="issueLoan()" class="bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-bold px-5 py-2.5 rounded-xl shadow transition">
            Disburse Loan
          </button>
        </div>
      </div>

      <div class="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
        <div class="p-4 border-b border-slate-200 flex justify-between items-center bg-slate-50/50">
          <div>
            <h2 class="font-bold text-base text-slate-900">Active Member Loans & Management</h2>
            <p class="text-xs text-slate-500">Only Admin can execute Partial Prepayment (reduce tenure or reduce EMI) or 1-Click Foreclosure.</p>
          </div>
          <span id="activeLoansCountBadge" class="text-xs font-semibold bg-emerald-100 text-emerald-800 px-2.5 py-1 rounded-full">0 Active</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-3">Member</th>
                <th class="px-3 py-3">Category</th>
                <th class="px-3 py-3">Sanction Date</th>
                <th class="px-3 py-3 text-right">Original Principal</th>
                <th class="px-3 py-3 text-right">Outstanding</th>
                <th class="px-3 py-3 text-right">Monthly EMI / Int.</th>
                <th class="px-3 py-3 text-right">Rate</th>
                <th class="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody id="loansBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 3: CORPUS & MEMBER EQUITY BREAKDOWN -->
    <section id="view-equity" class="tab-view hidden space-y-6">
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap justify-between items-center gap-3 mb-4">
          <div>
            <h2 class="font-bold text-lg text-slate-900">Total Group Corpus & Individual Member Equity</h2>
            <p class="text-xs text-slate-500">Live audit showing total money collected to date and <b>how much amount belongs to each member today</b>.</p>
          </div>
          <span id="equityModeBadge" class="text-xs bg-indigo-50 text-indigo-700 font-bold px-2.5 py-1 rounded border border-indigo-200">Equal 1/12th</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-3">Member Name</th>
                <th class="px-3 py-3 text-right">Accumulated Savings</th>
                <th class="px-3 py-3 text-right">+ Profit Share</th>
                <th class="px-3 py-3 text-right font-semibold text-slate-900">Gross Value</th>
                <th class="px-3 py-3 text-right text-red-600">&minus; Active Loan</th>
                <th class="px-3 py-3 text-right text-red-600">&minus; Unpaid Dues</th>
                <th class="px-4 py-3 text-right font-black text-emerald-800">Net Amount Belonging to Member</th>
                <th class="px-3 py-3 text-center">Share %</th>
                <th class="px-3 py-3 text-right">Max Borrow (200%)</th>
              </tr>
            </thead>
            <tbody id="equityBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 4: MEMBERS & ADMIN APPROVALS -->
    <section id="view-members" class="tab-view hidden space-y-6">
      <!-- PENDING GOOGLE OAUTH ACCESS REQUESTS -->
      <div id="pendingMembersCard" class="hidden bg-white p-5 rounded-2xl shadow-sm border-2 border-amber-300 bg-amber-50/20">
        <div class="flex justify-between items-center mb-3">
          <div>
            <h3 class="font-bold text-base text-amber-950 flex items-center gap-2">
              <span>⏳ Pending Google OAuth Access Requests</span>
              <span id="pendingSectionCount" class="bg-amber-400 text-slate-950 text-xs font-black px-2 py-0.5 rounded-full">0</span>
            </h3>
            <p class="text-xs text-amber-800">Users who attempted to sign in with their Google accounts and are awaiting Admin approval.</p>
          </div>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-amber-100/70 text-amber-950 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-2.5">User</th>
                <th class="px-3 py-2.5">Google Email</th>
                <th class="px-3 py-2.5 text-center">Status</th>
                <th class="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody id="pendingMembersBody" class="divide-y divide-amber-200/60"></tbody>
          </table>
        </div>
      </div>

      <!-- REGISTERED CLUB MEMBERS -->
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap justify-between items-center gap-2 mb-3">
          <div>
            <h2 class="font-bold text-base text-slate-900">Registered Club Members</h2>
            <p class="text-xs text-slate-500">
              Pre-add members with their Gmail accounts below. When they log in with Google, they gain <b>instant access</b>.
            </p>
          </div>
          <button id="btnSeed12" onclick="seed12Members()" class="hidden bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-300 text-xs font-bold px-3 py-2 rounded-xl shadow-sm">
            + Quick Seed 12 Group Members
          </button>
        </div>

        <div class="bg-slate-50 p-4 rounded-xl border border-slate-200 mb-5">
          <h3 id="memFormTitle" class="text-xs font-bold text-slate-700 uppercase mb-2">Pre-Add / Update Member</h3>
          <p class="text-xs text-slate-500 mb-2">Enter the member's full name and their Google account email (e.g. <span class="font-mono text-emerald-700">user@gmail.com</span>). Once saved, the member can immediately sign in.</p>
          <input type="hidden" id="editMemberId" />
          <div class="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <input id="memName" placeholder="Full Name *" class="border rounded-lg px-3 py-2 text-sm bg-white" />
            <input id="memEmail" type="email" placeholder="Google Account Email (Gmail) *" class="border rounded-lg px-3 py-2 text-sm bg-white" />
            <input id="memPhone" placeholder="Phone Number" class="border rounded-lg px-3 py-2 text-sm bg-white" />
            <input id="memHist" type="number" placeholder="Historical Savings (₹)" class="border rounded-lg px-3 py-2 text-sm bg-white" />
          </div>
          <div class="mt-3 flex gap-2">
            <button onclick="saveMember()" class="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-4 py-2 rounded-lg shadow transition">Save & Pre-Approve Member</button>
            <button onclick="resetMemberForm()" class="bg-slate-200 hover:bg-slate-300 text-slate-700 text-xs px-3 py-2 rounded-lg">Clear</button>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-3">Member Name</th>
                <th class="px-3 py-3">Google Email</th>
                <th class="px-3 py-3 text-right">Historical Savings</th>
                <th class="px-3 py-3 text-right">Total Savings</th>
                <th class="px-3 py-3 text-center">Google Sign-In Link</th>
                <th class="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody id="membersBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>

      <div class="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
        <div class="p-4 border-b border-slate-200 bg-slate-50/50 flex justify-between items-center">
          <div>
            <h3 class="font-bold text-sm text-slate-800">Member Exit & Payout Settlement History</h3>
            <p class="text-xs text-slate-500">Only Admin can execute member exit payouts.</p>
          </div>
          <span id="exitCountBadge" class="text-xs font-semibold bg-slate-100 text-slate-700 px-2.5 py-1 rounded">0 Exited</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-100 text-slate-600 uppercase font-semibold">
              <tr>
                <th class="px-4 py-2.5">Exit Date</th>
                <th class="px-3 py-2.5">Member</th>
                <th class="px-3 py-2.5 text-right">Savings Paid</th>
                <th class="px-3 py-2.5 text-right">Profit Share</th>
                <th class="px-3 py-2.5 text-right text-red-600">Loan Deducted</th>
                <th class="px-3 py-2.5 text-right text-red-600">Dues Deducted</th>
                <th class="px-3 py-2.5 text-right font-bold text-emerald-800">Net Payout</th>
                <th class="px-3 py-2.5">Mode</th>
                <th class="px-4 py-2.5">Notes</th>
              </tr>
            </thead>
            <tbody id="exitHistoryBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 5: GROUP CLOSURE & FINAL SETTLEMENT SHEET -->
    <section id="view-settlement" class="tab-view hidden">
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap justify-between items-center gap-3 mb-4">
          <div>
            <h2 class="font-bold text-base text-slate-900">Group Closure & Dissolution Payout Sheet</h2>
            <p class="text-xs text-slate-500">Simulates final dissolution: every member receives Own Savings + Share of Net Group Profit &minus; Remaining Loan Balances.</p>
          </div>
          <select id="settlementMode" onchange="loadSettlement()" class="border rounded-lg px-3 py-2 text-sm font-semibold bg-white">
            <option value="EQUAL">Equal Profit Split (1/12th each)</option>
            <option value="PRORATA">Pro-Rata Profit Split (By Savings Weight)</option>
          </select>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-3">Member</th>
                <th class="px-3 py-3 text-right">Own Savings</th>
                <th class="px-3 py-3 text-right">+ Profit Share</th>
                <th class="px-3 py-3 text-right text-red-600">&minus; Active Loan</th>
                <th class="px-3 py-3 text-right text-red-600">&minus; Pending Dues</th>
                <th class="px-4 py-3 text-right font-bold text-emerald-800">Final Net Payout</th>
              </tr>
            </thead>
            <tbody id="settlementBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB: IMPORT HISTORICAL DATA & CASH TALLY -->
    <section id="view-import" class="tab-view hidden space-y-6">
      <!-- 1. EXCEL-LIKE HISTORICAL DATA GRID & IMPORT/EXPORT (SEP 2015 – DEC 2026) -->
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="font-bold text-lg text-slate-900">Excel-Like Historical Register &amp; Import (Sep 2015 &rarr; Dec 2026)</h2>
            <p class="text-xs text-slate-500">
              Download an <b>Excel Workbook (.xlsx)</b> or <b>CSV</b> template, paste directly from Excel/Google Sheets, or edit inline in the spreadsheet grid below.
            </p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button onclick="downloadHistoricalExcelWorkbook()" class="bg-emerald-700 hover:bg-emerald-800 text-white font-bold text-xs px-3.5 py-2 rounded-xl shadow transition">
              📊 Download Excel (.xlsx)
            </button>
            <button onclick="downloadHistoricalTemplate()" class="bg-indigo-600 hover:bg-indigo-700 text-white font-bold text-xs px-3.5 py-2 rounded-xl shadow transition">
              ⬇️ Download CSV
            </button>
            <button onclick="loadCurrentIntoHistoricalEditor()" class="bg-slate-100 hover:bg-slate-200 text-slate-800 font-semibold text-xs px-3.5 py-2 rounded-xl border transition">
              Load Current DB
            </button>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-4 gap-3 bg-slate-50 p-4 rounded-xl border text-xs items-end">
          <div>
            <label class="block font-semibold text-slate-700 mb-1">Upload Excel (.xlsx/.xls) or CSV</label>
            <input type="file" id="histCsvFile" accept=".xlsx,.xls,.csv" onchange="handleHistoricalCsvFile(this)" class="w-full text-xs bg-white border rounded-lg p-1.5" />
          </div>
          <div>
            <label class="block font-semibold text-slate-700 mb-1">Ledger Start Month *</label>
            <input type="month" id="histStartMonth" value="2027-01" class="w-full border rounded-lg px-2.5 py-1.5 bg-white font-semibold" />
          </div>
          <div>
            <label class="block font-semibold text-slate-700 mb-1">Opening Cash / Profit Adj. (₹)</label>
            <input type="number" id="histOpeningCash" value="0" class="w-full border rounded-lg px-2.5 py-1.5 bg-white font-semibold" />
          </div>
          <label class="flex items-center gap-2 font-medium text-slate-700 pb-1.5 cursor-pointer">
            <input type="checkbox" id="histReplaceLoans" class="w-4 h-4 accent-emerald-600 rounded" />
            <span>Replace existing active loans</span>
          </label>
        </div>

        <!-- Grid Mode Switcher -->
        <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
          <div class="flex items-center gap-2">
            <button id="btnGridModeBaseline" onclick="switchImportGrid('baseline')" class="px-3.5 py-1.5 rounded-xl text-xs font-bold bg-emerald-600 text-white shadow-sm">
              1. Member Baseline Grid (Summary)
            </button>
            <button id="btnGridModeMonthly" onclick="switchImportGrid('monthly')" class="px-3.5 py-1.5 rounded-xl text-xs font-bold bg-slate-100 text-slate-700 hover:bg-slate-200">
              2. Month-by-Month Excel Grid (2015-09 &rarr; 2026-12)
            </button>
          </div>
          <span class="text-[11px] text-slate-500">Tip: You can <b>Paste (Ctrl+V)</b> rows copied from Excel / Google Sheets directly into the grid!</span>
        </div>

        <!-- GRID A: MEMBER BASELINE EXCEL-LIKE SPREADSHEET -->
        <div id="histBaselineGridPanel" class="space-y-3">
          <div class="overflow-x-auto border border-slate-300 rounded-xl shadow-inner">
            <table id="histBaselineTable" class="w-full text-xs text-left border-collapse">
              <thead class="bg-slate-200 text-slate-700 uppercase font-bold">
                <tr>
                  <th class="px-2 py-2 border border-slate-300">#</th>
                  <th class="px-2 py-2 border border-slate-300">Member Name</th>
                  <th class="px-2 py-2 border border-slate-300">Email</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Hist. Savings (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">EMI Orig (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">EMI Outst. (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Monthly EMI (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">1% Loan Orig (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">1% Loan Outst. (₹)</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Open Pend. Sav</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Open Pen. / A.F.</th>
                  <th class="px-2 py-2 border border-slate-300 text-center">Del</th>
                </tr>
              </thead>
              <tbody id="histPreviewBody" onpaste="handleExcelPasteBaseline(event)" class="divide-y divide-slate-200 bg-white">
                <tr><td colspan="12" class="px-4 py-4 text-center text-slate-400">Upload Excel/CSV, paste from Excel, or click "Load Current DB" / "+ Add Member Row".</td></tr>
              </tbody>
              <tfoot id="histBaselineFoot" class="bg-emerald-50 font-black text-slate-900 border-t-2 border-slate-300"></tfoot>
            </table>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-2">
            <button onclick="addBlankHistoricalRow()" class="bg-white hover:bg-slate-100 text-slate-700 border font-semibold text-xs px-3 py-2 rounded-xl">
              + Add Member Row
            </button>
            <button onclick="submitHistoricalImport()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-5 py-2.5 rounded-xl shadow transition">
              ✅ Save &amp; Import Member Baseline
            </button>
          </div>
        </div>

        <!-- GRID B: MONTH-BY-MONTH HISTORICAL LEDGER (SEP 2015 – DEC 2026) -->
        <div id="histMonthlyGridPanel" class="hidden space-y-3">
          <div class="bg-indigo-50/70 border border-indigo-200 rounded-xl p-3 flex flex-wrap items-end justify-between gap-3 text-xs">
            <div class="flex flex-wrap items-end gap-2.5">
              <div>
                <label class="block font-semibold text-indigo-950 mb-1">From Month</label>
                <input id="genFromMonth" type="month" value="2015-09" class="border rounded-lg px-2 py-1 bg-white font-semibold" />
              </div>
              <div>
                <label class="block font-semibold text-indigo-950 mb-1">To Month</label>
                <input id="genToMonth" type="month" value="2026-12" class="border rounded-lg px-2 py-1 bg-white font-semibold" />
              </div>
              <div>
                <label class="block font-semibold text-indigo-950 mb-1">Default Savings (₹)</label>
                <input id="genDefaultSav" type="number" value="1000" class="w-24 border rounded-lg px-2 py-1 bg-white font-semibold text-right" />
              </div>
              <button onclick="generateMonthlyHistoryMatrix()" class="bg-indigo-600 hover:bg-indigo-700 text-white font-bold px-3.5 py-1.5 rounded-lg shadow-sm transition">
                ⚡ Generate Monthly Rows for All Members
              </button>
            </div>
            <div class="flex flex-wrap items-end gap-2">
              <select id="histMonthFilterYear" onchange="renderMonthlyGrid()" class="border rounded-lg px-2 py-1 bg-white font-semibold">
                <option value="ALL">All Years</option>
                <option value="2015">2015</option><option value="2016">2016</option><option value="2017">2017</option>
                <option value="2018">2018</option><option value="2019">2019</option><option value="2020">2020</option>
                <option value="2021">2021</option><option value="2022">2022</option><option value="2023">2023</option>
                <option value="2024">2024</option><option value="2025">2025</option><option value="2026">2026</option>
              </select>
              <select id="histMonthFilterMember" onchange="renderMonthlyGrid()" class="border rounded-lg px-2 py-1 bg-white font-semibold">
                <option value="ALL">All Members</option>
              </select>
            </div>
          </div>

          <div class="overflow-x-auto max-h-96 overflow-y-auto border border-slate-300 rounded-xl shadow-inner">
            <table class="w-full text-xs text-left border-collapse">
              <thead class="bg-slate-200 text-slate-700 uppercase font-bold sticky top-0 z-10">
                <tr>
                  <th class="px-2 py-2 border border-slate-300">Cycle</th>
                  <th class="px-2 py-2 border border-slate-300">Member</th>
                  <th class="px-2 py-2 border border-slate-300 text-center">Present</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Savings Paid</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">EMI Prin Paid</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Interest Paid</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">Penalty Paid</th>
                  <th class="px-2 py-2 border border-slate-300 text-right">A/F Paid</th>
                  <th class="px-2 py-2 border border-slate-300 text-center">Del</th>
                </tr>
              </thead>
              <tbody id="histMonthlyBody" class="divide-y divide-slate-200 bg-white">
                <tr><td colspan="9" class="px-4 py-4 text-center text-slate-400">Upload an Excel workbook (Sheet: Monthly_Ledger_2015_2026) or click "⚡ Generate Monthly Rows" above.</td></tr>
              </tbody>
            </table>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div class="flex items-center gap-3">
              <span id="histMonthlyStatsLabel" class="font-bold text-slate-700">0 rows loaded</span>
              <label class="flex items-center gap-1.5 text-slate-600 cursor-pointer">
                <input type="checkbox" id="histZeroSummarySav" checked class="w-4 h-4 accent-emerald-600 rounded" />
                <span>Zero out <code>historical_savings</code> to avoid double-counting</span>
              </label>
            </div>
            <button onclick="submitMonthlyHistoricalImport()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold px-5 py-2.5 rounded-xl shadow transition">
              ✅ Import All Monthly History to Ledger
            </button>
          </div>
        </div>
      </div>

      <!-- 2. EASY PHYSICAL REGISTER TALLY & DENOMINATION CALCULATOR -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
          <div class="flex justify-between items-center mb-3">
            <div>
              <h3 class="font-bold text-base text-slate-900">Cycle Collection &amp; Cash Tally</h3>
              <p class="text-xs text-slate-500">Matches your physical register summary for <b id="tallyCycleLabel"></b></p>
            </div>
            <span id="tallyStatusBadge" class="text-xs font-bold px-2.5 py-1 rounded-full bg-slate-100 text-slate-700">Live</span>
          </div>

          <div class="space-y-2 text-xs bg-slate-50 p-4 rounded-xl border">
            <div class="flex justify-between"><span>Monthly Savings (M/S):</span><b id="tallySav">₹0</b></div>
            <div class="flex justify-between"><span>EMI Principal Paid:</span><b id="tallyEmi">₹0</b></div>
            <div class="flex justify-between"><span>1% Loan Repayments (Prepay/Foreclose):</span><b id="tallyLoanRepay">₹0</b></div>
            <div class="flex justify-between"><span>Interest (EMI + 1% Flex):</span><b id="tallyInt">₹0</b></div>
            <div class="flex justify-between"><span>Penalty (Late Fines):</span><b id="tallyPen">₹0</b></div>
            <div class="flex justify-between"><span>Absence Fine (A/F):</span><b id="tallyAbs">₹0</b></div>
            <div class="flex justify-between pt-2 border-t font-black text-sm text-emerald-800">
              <span>Total Cycle Collection:</span><span id="tallyTotalColl">₹0</span>
            </div>
            <div class="flex justify-between pt-1 text-slate-600">
              <span>+ Old Balance (Opening Cash):</span><b id="tallyOldBal">₹0</b>
            </div>
            <div class="flex justify-between text-slate-800 font-bold">
              <span>= Gross Available Cash:</span><span id="tallyGrossCash">₹0</span>
            </div>
            <div class="flex justify-between text-red-600">
              <span>&minus; New Loans Issued in Cycle:</span><b id="tallyNewLoans">₹0</b>
            </div>
            <div class="flex justify-between pt-2 border-t font-black text-base text-slate-900">
              <span>Expected Closing Cash Balance:</span><span id="tallyClosingCash">₹0</span>
            </div>
          </div>
        </div>

        <!-- Physical Cash Denomination & Bank Tally -->
        <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
          <h3 class="font-bold text-base text-slate-900 mb-1">Physical Cash Denomination &amp; Bank Tally</h3>
          <p class="text-xs text-slate-500 mb-3">Enter note counts &amp; cheque/UPI to tally against Cycle Collection or Closing Cash.</p>

          <div class="grid grid-cols-2 gap-2.5 text-xs mb-4">
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹500 &times;</span>
              <input id="den500" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹200 &times;</span>
              <input id="den200" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹100 &times;</span>
              <input id="den100" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹50 &times;</span>
              <input id="den50" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹20 &times;</span>
              <input id="den20" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="flex items-center justify-between bg-slate-50 px-3 py-1.5 rounded-lg border">
              <span class="font-bold">₹10 &times;</span>
              <input id="den10" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-20 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
            <div class="col-span-2 flex items-center justify-between bg-slate-50 px-3 py-2 rounded-lg border">
              <span class="font-bold">Cheque / UPI / Bank Balance (₹):</span>
              <input id="denBank" type="number" min="0" value="0" oninput="recalcDenominationTally()" class="w-32 border rounded px-2 py-1 text-right font-mono bg-white" />
            </div>
          </div>

          <div class="bg-slate-50 p-3.5 rounded-xl border space-y-2 text-xs">
            <div class="flex justify-between font-bold text-sm">
              <span>Physical Cash + Bank Counted:</span>
              <span id="denTotalCounted" class="text-indigo-800">₹0</span>
            </div>
            <div class="flex justify-between items-center">
              <span>Compare Against:</span>
              <select id="denCompareTarget" onchange="recalcDenominationTally()" class="border rounded px-2 py-1 bg-white font-semibold">
                <option value="COLLECTION">Total Cycle Collection</option>
                <option value="CLOSING">Expected Closing Cash Balance</option>
              </select>
            </div>
            <div id="denDiffBanner" class="p-2.5 rounded-lg font-bold text-center bg-slate-200 text-slate-700">
              Enter denominations to tally
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB: PRODUCT LAUNCH & FEATURE SIMULATOR -->
    <section id="view-simulate" class="tab-view hidden space-y-6">
      <div class="bg-indigo-50 border border-indigo-200 rounded-2xl p-4 text-xs text-indigo-950 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="font-bold text-base text-indigo-950">🧪 Product Launch &amp; Feature Simulation Sandbox</h2>
          <p class="text-indigo-800 mt-0.5">
            Test every club workflow before going live: create dummy members with sample loans, simulate meeting dates before/after the 15th, trigger late fines, absence fines, EMI payments, loan repayments, and PhonePe/Razorpay verification.
          </p>
        </div>
        <button onclick="openClearAllModal()" class="bg-red-600 hover:bg-red-700 text-white font-bold text-xs px-4 py-2 rounded-xl shadow transition shrink-0">
          🗑️ Clear Simulation Data
        </button>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- 1. Create Dummy Members & Sample Loans -->
        <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200 space-y-4">
          <div>
            <h3 class="font-bold text-base text-slate-900">1. Create Dummy Members &amp; Sample Loans</h3>
            <p class="text-xs text-slate-500">Quickly populate dummy members (<code>dummy1@pragati.sim</code>, etc.) to test collections, fines, and loans.</p>
          </div>
          <div class="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label class="block font-semibold text-slate-600 mb-1">Number of Dummy Members (1–20)</label>
              <input id="simDummyCount" type="number" min="1" max="20" value="12" class="w-full border rounded-lg px-3 py-2 font-semibold" />
            </div>
            <div>
              <label class="block font-semibold text-slate-600 mb-1">Initial Historical Savings (₹)</label>
              <input id="simDummySavings" type="number" min="0" value="10000" class="w-full border rounded-lg px-3 py-2 font-semibold" />
            </div>
          </div>
          <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer bg-slate-50 p-2.5 rounded-lg border">
            <input type="checkbox" id="simDummyWithLoans" checked class="w-4 h-4 accent-indigo-600 rounded" />
            <span>Also issue sample EMI &amp; 1% Flex loans to first 4 dummy members</span>
          </label>
          <button onclick="createDummyMembers()" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold text-xs px-4 py-2.5 rounded-xl shadow transition">
            + Create Dummy Members &amp; Sync Cycle
          </button>
        </div>

        <!-- 2. Evaluation Date & Meeting Cutoff Simulation -->
        <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200 space-y-4">
          <div>
            <h3 class="font-bold text-base text-slate-900">2. Simulate As-Of Date &amp; Meeting Cutoff</h3>
            <p class="text-xs text-slate-500">Test how dues and late fines behave before vs. after the monthly meeting date (e.g. 15th).</p>
          </div>
          <div class="space-y-2 text-xs">
            <label class="block font-semibold text-slate-600">Simulated As-Of Date</label>
            <div class="flex flex-wrap items-center gap-2">
              <input type="date" id="simAsOfDate" onchange="loadApp()" class="border border-indigo-300 rounded-lg px-3 py-2 text-sm bg-white font-semibold" />
              <span id="simAsOfStatusBadge" class="px-3 py-1 rounded-full text-xs font-bold bg-slate-100 text-slate-700">Evaluating</span>
            </div>
          </div>
          <div class="flex flex-wrap gap-2 pt-1">
            <button onclick="runSimulation('GENERATE_CYCLE')" class="bg-slate-100 hover:bg-slate-200 text-slate-800 border font-bold text-xs px-3.5 py-2 rounded-xl transition">
              🔄 Sync Cycle Demands &amp; Fines
            </button>
          </div>
        </div>
      </div>

      <!-- 3. Simulate All Club Features & Fines -->
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200 space-y-4">
        <div>
          <h3 class="font-bold text-base text-slate-900">3. Simulate Fines, Collections, EMI, Loan Repayments &amp; Online Verification</h3>
          <p class="text-xs text-slate-500">Run any scenario across your current or dummy members, then inspect the results in <b>Monthly Collection</b>, <b>Loans</b>, or <b>Import &amp; Tally</b>.</p>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
          <button onclick="runSimulation('PAY_ON_TIME')" class="p-3.5 rounded-xl border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-left transition">
            <div class="font-bold text-emerald-900 text-sm mb-1">✅ Paid On Time</div>
            <div class="text-emerald-700">Simulates Savings + EMI + Interest paid on meeting day (zero fine).</div>
          </button>

          <button onclick="runSimulation('MARK_MISSED_AND_FINE')" class="p-3.5 rounded-xl border border-amber-200 bg-amber-50 hover:bg-amber-100 text-left transition">
            <div class="font-bold text-amber-900 text-sm mb-1">⏰ Missed &amp; Late Fines</div>
            <div class="text-amber-800">Marks unpaid &amp; applies 10% savings + 5% EMI/loan fine if past due date.</div>
          </button>

          <button onclick="runSimulation('SIMULATE_ABSENCE')" class="p-3.5 rounded-xl border border-red-200 bg-red-50 hover:bg-red-100 text-left transition">
            <div class="font-bold text-red-900 text-sm mb-1">🚫 Meeting Absence</div>
            <div class="text-red-800">Marks sample members Absent &amp; applies ₹100 Absence Fine (A/F).</div>
          </button>

          <button onclick="openSimLoanRepayPrompt()" class="p-3.5 rounded-xl border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-left transition">
            <div class="font-bold text-indigo-900 text-sm mb-1">💳 Loan Repayment</div>
            <div class="text-indigo-800">Simulates partial or full repayment on any active EMI / 1% Flex loan.</div>
          </button>

          <button onclick="runSimulation('SIMULATE_PAYMENT_REQUEST')" class="p-3.5 rounded-xl border border-purple-200 bg-purple-50 hover:bg-purple-100 text-left transition">
            <div class="font-bold text-purple-900 text-sm mb-1">📱 PhonePe / Ref ID</div>
            <div class="text-purple-800">Submits a sample member PhonePe payment into Admin Verification Queue.</div>
          </button>
        </div>
      </div>
    </section>

    <!-- TAB 6: RULES, EFFECTIVE RATES & ADMIN CONFIG -->
    <section id="view-settings" class="tab-view hidden space-y-6">
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <h2 class="font-bold text-base text-slate-900 mb-1">Effective-Dated Interest Rates & Penalty Rules</h2>
        <p class="text-xs text-slate-500 mb-4">
          Configure rates with date validity. When changing an interest rate, choose whether to <b>apply to new loans only</b> or <b>also update existing active loans</b>.
        </p>

        <input type="hidden" id="editRateId" />
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-sm">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Rule Type *</label>
            <select id="rateRuleType" class="w-full border rounded-lg px-2.5 py-2 bg-white">
              <option value="EMI_RATE_PA">EMI Loan Interest (% p.a.)</option>
              <option value="FLEX_RATE_PM">Flex Loan Interest (% / month)</option>
              <option value="LATE_SAVINGS_PENALTY">Late Fine - Monthly Savings (% / missing mo.)</option>
              <option value="LATE_INT_PENALTY">Late Fine - EMI & Monthly Loan (%)</option>
              <option value="ABSENCE_FINE">Meeting Absence Fine (₹)</option>
              <option value="FORECLOSURE_PENALTY">Foreclosure Penalty (%)</option>
            </select>
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Rate / Amount Value *</label>
            <input id="rateValue" type="number" step="0.01" placeholder="e.g. 10 or 100" class="w-full border rounded-lg px-2.5 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Effective From *</label>
            <input id="rateFrom" type="date" class="w-full border rounded-lg px-2.5 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">End Date (Optional)</label>
            <input id="rateTo" type="date" class="w-full border rounded-lg px-2.5 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Notes / Resolution Ref</label>
            <input id="rateNotes" placeholder="e.g. AGM Decision" class="w-full border rounded-lg px-2.5 py-2" />
          </div>
        </div>

        <div id="rateLoanTargetSection" class="mt-3 p-3 bg-slate-50 border rounded-lg text-xs space-y-1.5">
          <p class="font-bold text-slate-700">When applying this interest rate change:</p>
          <div class="flex flex-wrap gap-4">
            <label class="flex items-center gap-1.5 cursor-pointer">
              <input type="radio" name="rateTargetRadio" value="NEW_ONLY" checked class="accent-emerald-600" />
              <span>Apply to <b>NEW loans only</b> (leave existing active loans unchanged)</span>
            </label>
            <label class="flex items-center gap-1.5 cursor-pointer">
              <input type="radio" name="rateTargetRadio" value="EXISTING_TOO" class="accent-emerald-600" />
              <span>Also update <b>ALL existing active loans</b> to this new rate (recalculates EMI)</span>
            </label>
          </div>
        </div>

        <div class="mt-3 flex gap-2">
          <button onclick="saveRateRule()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-sm px-4 py-2 rounded-lg shadow transition">
            Save Rate / Rule
          </button>
          <button onclick="resetRateForm()" class="bg-slate-200 hover:bg-slate-300 text-slate-700 text-sm px-3 py-2 rounded-lg">Clear</button>
        </div>

        <div class="mt-5 overflow-x-auto border rounded-xl">
          <table class="w-full text-sm text-left">
            <thead class="bg-slate-100 text-slate-600 text-xs uppercase font-semibold">
              <tr>
                <th class="px-4 py-2.5">Rule Type</th>
                <th class="px-3 py-2.5 text-right">Value</th>
                <th class="px-3 py-2.5">Effective From</th>
                <th class="px-3 py-2.5">End Date</th>
                <th class="px-3 py-2.5">Notes</th>
                <th class="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody id="ratesBody" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
      </div>

      <!-- General Group Settings & Google OAuth Config -->
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200 max-w-3xl">
        <h2 class="font-bold text-base text-slate-900 mb-1">General Group Settings & Google OAuth Config</h2>
        <p class="text-xs text-slate-500 mb-4">Members cannot change configuration. Only Admin can update these parameters.</p>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Group Name</label>
            <input id="cfgName" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Monthly Saving Amount per Member (₹)</label>
            <input id="cfgSaving" type="number" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Max Loan % of Member Savings</label>
            <input id="cfgMaxSavingsPct" type="number" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Member Exit Profit Share Mode</label>
            <select id="cfgExitMode" class="w-full border rounded-lg px-3 py-2 bg-white">
              <option value="EQUAL">Equal Share (1/N split of group profit)</option>
              <option value="PRORATA">Pro-Rata Share (by savings weight)</option>
            </select>
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Google OAuth Client ID</label>
            <input id="cfgGoogleClientId" placeholder="e.g. xxxxx.apps.googleusercontent.com" class="w-full border rounded-lg px-3 py-2 text-xs" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Admin Google Account Email (Optional)</label>
            <input id="cfgAdminEmail" type="email" placeholder="admin@gmail.com" class="w-full border rounded-lg px-3 py-2 text-xs" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Max EMI Loan Cap (₹)</label>
            <input id="cfgEmiMax" type="number" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Max Flex Loan Cap (₹)</label>
            <input id="cfgFlexMax" type="number" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Historical Corpus Adjustment (₹)</label>
            <input id="cfgAdj" type="number" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Admin Password / PIN</label>
            <input id="cfgPin" type="password" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Ledger Calculation Start Month</label>
            <input id="cfgLedgerStartMonth" type="month" value="2027-01" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Razorpay Key ID (Online Payments)</label>
            <input id="cfgRazorpayKeyId" placeholder="rzp_live_... or rzp_test_..." class="w-full border rounded-lg px-3 py-2 font-mono text-xs" />
          </div>
        </div>
        <button onclick="saveSettings()" class="mt-4 bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-sm px-6 py-2.5 rounded-xl shadow transition">
          Save Group Settings
        </button>
      </div>

      <!-- MONTHLY MEETING DATE SCHEDULE (FUTURE-ONLY) -->
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h2 class="font-bold text-base text-slate-900">Monthly Meeting &amp; Payment Due Date (Future-Only)</h2>
            <p class="text-xs text-slate-500">
              Members who do not pay on or before the meeting date incur late fines. Changing this date applies <b>only to future months</b>.
            </p>
          </div>
          <span id="cfgMeetingDayCurrentBadge" class="text-xs bg-emerald-50 text-emerald-800 border border-emerald-200 font-bold px-3 py-1 rounded-full">
            Current: 15th of month
          </span>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-sm items-end">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">New Meeting Day of Month (1–28)</label>
            <input id="cfgMeetingDay" type="number" min="1" max="28" value="15" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Effective From Future Month *</label>
            <input id="cfgMeetingEffectiveFrom" type="month" class="w-full border rounded-lg px-3 py-2" />
          </div>
          <div>
            <button onclick="saveMeetingDay()" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold text-sm px-4 py-2 rounded-xl shadow transition">
              Schedule Future Meeting Date
            </button>
          </div>
        </div>
      </div>

      <!-- DANGER ZONE: CLEAR ALL DATA (DOUBLE CONFIRMATION) -->
      <div class="bg-red-50/60 p-5 rounded-2xl shadow-sm border border-red-200">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="font-bold text-base text-red-900">Danger Zone: Clear All Simulation &amp; Ledger Data</h2>
            <p class="text-xs text-red-700 mt-0.5">
              Permanently wipe all monthly collections, fines, loans, loan payments, exits, and audit logs to start fresh or re-simulate. Requires double confirmation.
            </p>
          </div>
          <button onclick="openClearAllModal()" class="bg-red-600 hover:bg-red-700 text-white font-bold text-xs px-4 py-2.5 rounded-xl shadow transition shrink-0">
            🗑️ Clear All Data...
          </button>
        </div>
      </div>
    </section>

    <!-- TAB 7: AUDIT TRAIL & ACTIVITY LOG -->
    <section id="view-audit" class="tab-view hidden space-y-6">
      <div class="bg-white p-5 rounded-2xl shadow-sm border border-slate-200">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 class="font-bold text-lg text-slate-900">Audit Trail & System Activity Log</h2>
            <p class="text-xs text-slate-500">
              Complete, tamper-evident log of all actions: loan disbursements, updates, deletions, foreclosures, collections, and rate changes.
            </p>
          </div>
          <div class="flex items-center gap-2">
            <select id="auditFilterEntity" onchange="loadAuditLogs()" class="border rounded-lg px-3 py-1.5 text-xs bg-white font-medium">
              <option value="ALL">All Entities</option>
              <option value="LOAN">Loans</option>
              <option value="LEDGER">Ledger & Collections</option>
              <option value="MEMBER">Members</option>
              <option value="RATE_SCHEDULE">Rate Schedules</option>
              <option value="SETTINGS">Group Settings</option>
            </select>
            <button onclick="loadAuditLogs()" class="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-3 py-1.5 rounded-lg shadow transition">
              Refresh
            </button>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-100 text-slate-600 uppercase font-semibold">
              <tr>
                <th class="px-3 py-2.5">Timestamp (IST)</th>
                <th class="px-3 py-2.5">User / Admin Email</th>
                <th class="px-3 py-2.5">Action</th>
                <th class="px-3 py-2.5">Entity</th>
                <th class="px-4 py-2.5">Change Details</th>
              </tr>
            </thead>
            <tbody id="auditLogsBody" class="divide-y divide-slate-200 font-mono">
              <tr><td colspan="5" class="px-4 py-3 text-center text-slate-400">Loading audit records...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  </main>

  <!-- ==================================================================== -->
  <!-- MODALS -->
  <!-- ==================================================================== -->

  <!-- MODAL: Bulk Payment Collection (Multi-Member Select & Collect) -->
  <div id="bulkCollectModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-3xl max-w-2xl w-full p-6 shadow-2xl max-h-[90vh] flex flex-col">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Bulk Monthly Collection</h3>
          <p id="bulkModalSubtitle" class="text-xs text-slate-500">Collect dues for selected members</p>
        </div>
        <button onclick="closeBulkCollectModal()" class="text-slate-400 hover:text-slate-600 text-xl font-bold">&times;</button>
      </div>

      <!-- Summary Chips -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-3.5 text-xs">
        <div class="p-2.5 bg-slate-50 rounded-xl border"><span class="text-slate-500 block">Selected</span><b id="bulkSummaryCount" class="text-sm font-bold text-slate-900">0</b></div>
        <div class="p-2.5 bg-slate-50 rounded-xl border"><span class="text-slate-500 block">Savings Total</span><b id="bulkSummarySav" class="text-sm font-bold text-slate-900">₹0</b></div>
        <div class="p-2.5 bg-slate-50 rounded-xl border"><span class="text-slate-500 block">Loan Dues Total</span><b id="bulkSummaryLoans" class="text-sm font-bold text-slate-900">₹0</b></div>
        <div class="p-2.5 bg-emerald-50 rounded-xl border border-emerald-200"><span class="text-emerald-700 block font-semibold">Total Collection</span><b id="bulkSummaryGrand" class="text-base font-black text-emerald-800">₹0</b></div>
      </div>

      <!-- Batch Options -->
      <div class="bg-slate-50 p-3.5 rounded-xl border mb-3 space-y-2 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <label class="flex items-center gap-2 font-semibold text-slate-700 cursor-pointer">
            <input type="checkbox" id="bulkAttendedAll" checked class="w-4 h-4 accent-emerald-600 rounded" onchange="onBulkAttendedAllToggle(this.checked)" />
            <span>Mark All Selected Members Present (Uncheck to mark all Absent & apply fine)</span>
          </label>
          <div class="flex items-center gap-2">
            <span class="text-slate-600">Payment Date:</span>
            <input type="date" id="bulkCollectionDate" class="border rounded-lg px-2 py-1 text-xs bg-white font-medium" />
          </div>
        </div>
      </div>

      <!-- Scrollable Member List -->
      <div class="overflow-y-auto flex-1 border rounded-xl mb-4">
        <table class="w-full text-xs text-left">
          <thead class="bg-slate-100 text-slate-600 uppercase font-semibold sticky top-0">
            <tr>
              <th class="px-3 py-2">Member</th>
              <th class="px-2 py-2 text-center">Present?</th>
              <th class="px-2 py-2 text-right">Savings (₹)</th>
              <th class="px-2 py-2 text-right">Loan Prin. (₹)</th>
              <th class="px-2 py-2 text-right">Interest (₹)</th>
              <th class="px-2 py-2 text-right">Fines & Pen. (₹)</th>
              <th class="px-3 py-2 text-right">Total Payable</th>
            </tr>
          </thead>
          <tbody id="bulkModalBody" class="divide-y divide-slate-200"></tbody>
        </table>
      </div>

      <!-- Action Buttons -->
      <div class="flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeBulkCollectModal()" class="px-4 py-2 text-xs text-slate-600 hover:bg-slate-100 rounded-xl font-medium">Cancel</button>
        <button onclick="submitBulkCollection()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold px-6 py-2.5 rounded-xl text-xs shadow transition">
          Confirm & Collect (<span id="bulkModalBtnAmt">₹0</span>)
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Single Payment Collection -->
  <div id="payModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl max-h-[90vh] overflow-y-auto">
      <h3 id="payModalTitle" class="font-bold text-lg text-slate-900 mb-3">Record Monthly Collection</h3>
      <input type="hidden" id="payLedgerId" />
      <div class="space-y-3 text-sm">
        <label class="flex items-center gap-2 font-medium bg-slate-50 p-2.5 rounded-lg border cursor-pointer">
          <input type="checkbox" id="payAttended" onchange="onPayAttendedChange()" class="w-4 h-4 accent-emerald-600 rounded" />
          <span>Attended Monthly Meeting (uncheck to mark Absent & apply ₹<b id="modalAbsFineRate">100</b> fine)</span>
        </label>

        <div id="pendingFineBreakdownBox" class="hidden bg-amber-50 border border-amber-200 rounded-xl p-3 text-xs space-y-1.5">
          <div class="font-bold text-amber-900 flex justify-between">
            <span>Pending Months Fine Breakdown</span>
            <span id="pendingFineTotalLabel">₹0</span>
          </div>
          <div id="pendingFineBreakdownList" class="text-[11px] text-amber-800 space-y-0.5"></div>
        </div>

        <div class="grid grid-cols-2 gap-2 items-center">
          <span class="text-xs text-slate-600">Savings Paid (Due: ₹<b id="dueSav">0</b>)</span>
          <input id="paidSav" type="number" oninput="onApplyLatePenChange()" class="border rounded-lg px-3 py-1.5 text-right font-medium" />
        </div>
        <div class="grid grid-cols-2 gap-2 items-center">
          <span class="text-xs text-slate-600">Loan Principal Paid (Due: ₹<b id="duePrin">0</b>)</span>
          <input id="paidPrin" type="number" oninput="onApplyLatePenChange()" class="border rounded-lg px-3 py-1.5 text-right font-medium" />
        </div>
        <div class="grid grid-cols-2 gap-2 items-center">
          <span class="text-xs text-slate-600">Loan Interest Paid (Due: ₹<b id="dueInt">0</b>)</span>
          <input id="paidInt" type="number" oninput="onApplyLatePenChange()" class="border rounded-lg px-3 py-1.5 text-right font-medium" />
        </div>
        <div class="grid grid-cols-2 gap-2 items-center">
          <span class="text-xs text-slate-600">Late/Pending Fine Paid (Due: ₹<b id="duePen">0</b>)</span>
          <input id="paidPen" type="number" class="border rounded-lg px-3 py-1.5 text-right font-medium" />
        </div>
        <div class="grid grid-cols-2 gap-2 items-center">
          <span class="text-xs text-slate-600">Absence Fine Paid (Due: ₹<b id="dueFine">0</b>)</span>
          <input id="paidFine" type="number" class="border rounded-lg px-3 py-1.5 text-right font-medium" />
        </div>
        <label class="flex items-center gap-2 text-amber-800 bg-amber-50 p-2 rounded-lg border border-amber-200 text-xs cursor-pointer">
          <input type="checkbox" id="applyLatePen" onchange="onApplyLatePenChange()" class="w-4 h-4 accent-amber-600 rounded" />
          <span>Apply Active Late Fine (Savings: <span id="modalSavingsPenPct">10</span>% / EMI & Loan: <span id="modalPenaltyPct">5</span>%) on Current Unpaid Items</span>
        </label>
      </div>
      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closePayModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitPayment()" class="bg-emerald-600 hover:bg-emerald-700 text-white px-5 py-2 rounded-lg text-sm font-bold shadow transition">Save Collection</button>
      </div>
    </div>
  </div>

  <!-- MODAL: Partial Prepayment -->
  <div id="prepayModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Make Partial Prepayment</h3>
          <p id="prepaySubtitle" class="text-xs text-slate-500"></p>
        </div>
        <button onclick="closePrepayModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <input type="hidden" id="prepayLoanId" />
      <div class="space-y-3.5 text-sm">
        <div class="bg-slate-50 p-3 rounded-xl border flex justify-between">
          <span class="text-slate-600">Current Outstanding:</span>
          <span id="prepayCurrentOut" class="font-bold text-slate-900">₹0</span>
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Prepayment Amount (₹) *</label>
          <input id="prepayAmount" type="number" placeholder="Enter amount to repay" class="w-full border rounded-lg px-3 py-2 text-base font-bold text-emerald-800" />
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Payment Date</label>
          <input id="prepayDate" type="date" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>

        <div id="prepayAdjustmentContainer">
          <label class="block text-xs font-semibold text-slate-600 mb-1">EMI Adjustment Preference</label>
          <select id="prepayEmiMode" class="w-full border rounded-lg px-3 py-2 text-sm bg-white">
            <option value="REDUCE_TENURE">Reduce Loan Tenure (Keep same monthly EMI, loan finishes earlier)</option>
            <option value="REDUCE_EMI">Reduce Monthly EMI (Keep original tenure, lower the monthly installment)</option>
          </select>
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Notes / Receipt Ref</label>
          <input id="prepayNotes" placeholder="e.g. Bank Transfer Ref / Cash" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closePrepayModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitPrepayment()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold px-5 py-2 rounded-lg text-sm shadow transition">
          Confirm Prepayment
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Foreclosure -->
  <div id="forecloseModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Foreclose Loan (Full Closure)</h3>
          <p id="forecloseSubtitle" class="text-xs text-slate-500"></p>
        </div>
        <button onclick="closeForecloseModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <input type="hidden" id="forecloseLoanId" />
      <div class="space-y-3 text-sm">
        <div class="bg-slate-50 p-3.5 rounded-xl border space-y-2 text-xs">
          <div class="flex justify-between">
            <span class="text-slate-600">Outstanding Principal:</span>
            <span id="fcPrin" class="font-bold text-slate-900">₹0</span>
          </div>
          <div class="flex justify-between">
            <span class="text-slate-600">Accrued Interest for Period:</span>
            <span id="fcInt" class="font-semibold text-slate-700">₹0</span>
          </div>
          <div class="flex justify-between">
            <span class="text-slate-600">Foreclosure Fee (<span id="fcPenPct">0</span>%):</span>
            <span id="fcFee" class="font-semibold text-slate-700">₹0</span>
          </div>
          <div class="flex justify-between pt-2 border-t font-black text-sm text-emerald-800">
            <span>Total Settlement Payable:</span>
            <span id="fcTotal">₹0</span>
          </div>
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Foreclosure Date</label>
          <input id="forecloseDate" type="date" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Notes</label>
          <input id="forecloseNotes" placeholder="e.g. Cleared via UPI" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeForecloseModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitForeclosure()" class="bg-red-600 hover:bg-red-700 text-white font-bold px-5 py-2 rounded-lg text-sm shadow transition">
          Confirm Full Foreclosure
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Member Exit & Payout Settlement -->
  <div id="exitModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Member Withdrawal & Exit Settlement</h3>
          <p id="exitSubtitle" class="text-xs text-slate-500"></p>
        </div>
        <button onclick="closeExitModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <input type="hidden" id="exitMemberId" />
      <div class="space-y-3.5 text-sm">
        <div class="bg-slate-50 p-4 rounded-xl border space-y-2 text-xs">
          <div class="flex justify-between">
            <span class="text-slate-600">Total Accumulated Savings:</span>
            <span id="exitOwnSav" class="font-bold text-slate-900">₹0</span>
          </div>
          <div class="flex justify-between">
            <span class="text-slate-600">+ Share of Net Group Profit:</span>
            <span id="exitProfit" class="font-semibold text-emerald-700">+₹0</span>
          </div>
          <div class="flex justify-between">
            <span class="text-slate-600">&minus; Active Loan Principal (Auto-Cleared):</span>
            <span id="exitLoanDed" class="font-semibold text-red-600">&minus;₹0</span>
          </div>
          <div class="flex justify-between">
            <span class="text-slate-600">&minus; Unpaid Monthly Ledger Dues:</span>
            <span id="exitDuesDed" class="font-semibold text-red-600">&minus;₹0</span>
          </div>
          <div class="flex justify-between pt-2.5 border-t text-sm font-black text-slate-900">
            <span>Net Settlement Payout to Member:</span>
            <span id="exitNetPayout" class="text-base text-emerald-700">₹0</span>
          </div>
        </div>

        <div id="exitCashWarning" class="hidden p-2.5 bg-red-50 border border-red-200 text-red-700 text-xs rounded-lg">
          Warning: Group cash in hand is insufficient to disburse this payout!
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Exit Date *</label>
            <input id="exitDate" type="date" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Payout Mode</label>
            <select id="exitMode" class="w-full border rounded-lg px-3 py-2 text-sm bg-white">
              <option value="Bank Transfer">Bank Transfer (NEFT/IMPS)</option>
              <option value="UPI">UPI Payment</option>
              <option value="Cash">Cash in Hand</option>
              <option value="Cheque">Cheque</option>
            </select>
          </div>
        </div>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Notes / Resolution</label>
          <input id="exitNotes" placeholder="Reason / receipt number" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeExitModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button id="btnConfirmExit" onclick="submitExitSettlement()" class="bg-red-600 hover:bg-red-700 text-white font-bold px-5 py-2 rounded-lg text-sm shadow transition">
          Confirm Exit & Disburse Payout
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Edit Issued Loan (Admin CRUD) -->
  <div id="editLoanModal" class="fixed inset-0 bg-slate-900/70 hidden items-center justify-center z-40 p-4">
    <div class="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Edit Issued Loan</h3>
          <p class="text-xs text-slate-500">
            Modify principal, outstanding balance, tenure, or status for <b id="editLoanMemberName" class="text-slate-800"></b>
            (<span id="editLoanTypeBadge" class="font-semibold text-emerald-800"></span>)
          </p>
        </div>
        <button onclick="closeEditLoanModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <input type="hidden" id="editLoanId" />
      <div class="space-y-3 text-sm">
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Original Principal (₹)</label>
            <input id="editLoanPrincipal" type="number" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Outstanding Balance (₹)</label>
            <input id="editLoanOutstanding" type="number" class="w-full border rounded-lg px-3 py-2 text-sm font-bold text-amber-700" />
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Interest Rate (%)</label>
            <input id="editLoanRate" type="number" step="0.1" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Tenure (Months)</label>
            <input id="editLoanTenure" type="number" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Sanction Date</label>
            <input id="editLoanStartDate" type="date" class="w-full border rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="block text-xs font-semibold text-slate-600 mb-1">Loan Status</label>
            <select id="editLoanStatus" class="w-full border rounded-lg px-3 py-2 text-sm bg-white">
              <option value="ACTIVE">ACTIVE</option>
              <option value="FORECLOSED">FORECLOSED</option>
              <option value="PAID_OFF">PAID_OFF</option>
            </select>
          </div>
        </div>

        <label class="flex items-center gap-2 text-xs text-slate-600 pt-1">
          <input type="checkbox" id="editLoanDynamic" class="w-4 h-4 accent-emerald-600 rounded" />
          <span>Follow dynamic effective rate changes</span>
        </label>

        <div>
          <label class="block text-xs font-semibold text-slate-600 mb-1">Reason / Audit Notes</label>
          <input id="editLoanNotes" placeholder="Reason for change (recorded in Audit Log)" class="w-full border rounded-lg px-3 py-2 text-sm" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeEditLoanModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitEditLoan()" class="bg-indigo-600 hover:bg-indigo-700 text-white font-bold px-5 py-2 rounded-lg text-sm shadow transition">
          Save Changes
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Double-Confirmed Clear All Data -->
  <div id="clearAllModal" class="fixed inset-0 bg-slate-900/80 hidden items-center justify-center z-50 p-4">
    <div class="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-red-200">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-red-800">⚠️ Confirm Clear All Data (Step 2 of 2)</h3>
          <p class="text-xs text-slate-500">This action cannot be undone.</p>
        </div>
        <button onclick="closeClearAllModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <div class="bg-red-50 border border-red-200 rounded-xl p-3 text-xs text-red-900 mb-4 space-y-1">
        <p class="font-bold">The following data will be permanently deleted:</p>
        <ul class="list-disc pl-4 space-y-0.5">
          <li>All monthly collection &amp; attendance records</li>
          <li>All issued loans, prepayments &amp; foreclosures</li>
          <li>All member exit records &amp; audit logs</li>
          <li>Historical savings reset to ₹0</li>
        </ul>
      </div>

      <div class="space-y-3 text-xs">
        <label class="flex items-center gap-2 bg-slate-50 p-2.5 rounded-lg border cursor-pointer">
          <input type="checkbox" id="clearIncludeMembers" class="w-4 h-4 accent-red-600 rounded" />
          <span>Also delete non-admin members (uncheck to keep authorized members for simulation)</span>
        </label>

        <div>
          <label class="block font-semibold text-slate-700 mb-1">Type <code class="bg-red-100 text-red-800 px-1.5 py-0.5 rounded font-mono">CLEAR ALL DATA</code> to confirm *</label>
          <input id="clearConfirmPhrase" placeholder="CLEAR ALL DATA" class="w-full border border-red-300 rounded-lg px-3 py-2 font-mono text-xs focus:ring-2 focus:ring-red-500 outline-none" />
        </div>

        <div>
          <label class="block font-semibold text-slate-700 mb-1">Enter Admin Password *</label>
          <input id="clearAdminPassword" type="password" placeholder="Admin Password" class="w-full border rounded-lg px-3 py-2 text-xs focus:ring-2 focus:ring-red-500 outline-none" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeClearAllModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitClearAllData()" class="bg-red-600 hover:bg-red-700 text-white font-bold px-4 py-2 rounded-lg text-sm shadow transition">
          Permanently Clear All Data
        </button>
      </div>
    </div>
  </div>

  <!-- MODAL: Member Pay Online (Razorpay) / Submit Cash, PhonePe or UPI Reference ID -->
  <div id="memberPayModal" class="fixed inset-0 bg-slate-900/75 hidden items-center justify-center z-50 p-4">
    <div class="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl max-h-[90vh] overflow-y-auto">
      <div class="flex justify-between items-start mb-3">
        <div>
          <h3 class="font-bold text-lg text-slate-900">Pay Monthly Dues / Submit Reference</h3>
          <p class="text-xs text-slate-500">Cycle: <b id="memPayCycleLabel"></b></p>
        </div>
        <button onclick="closeMemberPayModal()" class="text-slate-400 hover:text-slate-600 text-lg">&times;</button>
      </div>

      <!-- Razorpay Online Checkout Box -->
      <div id="razorpayActionBox" class="mb-4 p-3.5 rounded-xl border border-indigo-200 bg-indigo-50/70 space-y-2 text-xs">
        <div class="flex items-center justify-between">
          <span class="font-bold text-indigo-950">⚡ Pay Online via Razorpay</span>
          <span id="rzpStatusPill" class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-100 text-indigo-800">Gateway</span>
        </div>
        <p id="rzpHelperText" class="text-[11px] text-indigo-800">Pay instantly via UPI, Card, or NetBanking with Razorpay.</p>
        <button id="btnPayRazorpay" onclick="payViaRazorpay()" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 rounded-xl shadow transition">
          Pay Online with Razorpay
        </button>
      </div>

      <div class="relative my-3">
        <div class="absolute inset-0 flex items-center"><div class="w-full border-t border-slate-200"></div></div>
        <div class="relative flex justify-center text-[10px] uppercase"><span class="bg-white px-2 text-slate-400 font-semibold">Or Submit Cash / PhonePe / UPI Reference ID</span></div>
      </div>

      <div class="space-y-3 text-xs">
        <div class="grid grid-cols-2 gap-2.5">
          <div>
            <label class="block font-semibold text-slate-600 mb-1">Payment Mode *</label>
            <select id="memPayMode" class="w-full border rounded-lg px-2.5 py-2 bg-white font-semibold">
              <option value="PHONEPE">PhonePe</option>
              <option value="UPI">UPI / GPay / Paytm</option>
              <option value="CASH">Cash Paid to Admin</option>
              <option value="BANK_TRANSFER">Bank Transfer (NEFT/IMPS)</option>
              <option value="RAZORPAY">Razorpay Payment ID</option>
            </select>
          </div>
          <div>
            <label class="block font-semibold text-slate-600 mb-1">Amount Paid (₹) *</label>
            <input id="memPayAmount" type="number" class="w-full border rounded-lg px-3 py-2 text-right font-bold text-emerald-800" />
          </div>
        </div>

        <div>
          <label class="block font-semibold text-slate-600 mb-1">Reference / Transaction / Receipt ID *</label>
          <input id="memPayRefId" placeholder="e.g. T26122010359988 or Cash Receipt #12" class="w-full border rounded-lg px-3 py-2 font-mono" />
        </div>

        <div>
          <label class="block font-semibold text-slate-600 mb-1">Notes (Optional)</label>
          <input id="memPayNotes" placeholder="Any remarks for Admin verification" class="w-full border rounded-lg px-3 py-2" />
        </div>
      </div>

      <div class="mt-5 flex justify-end gap-2 pt-3 border-t">
        <button onclick="closeMemberPayModal()" class="px-4 py-2 text-sm text-slate-600 hover:bg-slate-100 rounded-lg">Cancel</button>
        <button onclick="submitMemberPaymentRequest()" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold px-4 py-2 rounded-lg text-sm shadow transition">
          Submit for Admin Approval
        </button>
      </div>
    </div>
  </div>

  <!-- JAVASCRIPT LOGIC -->
  <script>
    window.APP_CONFIG = {
      google_client_id: "__GOOGLE_CLIENT_ID__",
      group_name: "__GROUP_NAME__"
    };

    let AUTH_TOKEN = sessionStorage.getItem("pragati_auth_token") || sessionStorage.getItem("sangha_auth_token") || "";
    let ADMIN_PIN = sessionStorage.getItem("pragati_pin") || sessionStorage.getItem("sangha_pin") || "";
    let CURRENT_ROLE = sessionStorage.getItem("pragati_role") || sessionStorage.getItem("sangha_role") || "";
    let STATE = null;
    let selectedLedgerIds = new Set();

    let GSI_INITIALIZED_CLIENT_ID = "";

    function initGoogleAuth() {
      const clientId = (window.APP_CONFIG && window.APP_CONFIG.google_client_id) ? window.APP_CONFIG.google_client_id.trim() : "";
      const wrapper = document.getElementById("googleBtnWrapper");
      const unconfiguredNotice = document.getElementById("googleNotConfiguredMsg");

      if (!clientId) {
        if (wrapper) wrapper.innerHTML = "";
        if (unconfiguredNotice) unconfiguredNotice.classList.remove("hidden");
        return;
      }

      if (unconfiguredNotice) unconfiguredNotice.classList.add("hidden");
      if (GSI_INITIALIZED_CLIENT_ID === clientId && wrapper && wrapper.childElementCount > 0) {
        return;
      }

      let attempts = 0;
      function tryRender() {
        if (window.google && google.accounts && google.accounts.id) {
          try {
            if (GSI_INITIALIZED_CLIENT_ID !== clientId) {
              google.accounts.id.initialize({
                client_id: clientId,
                callback: handleGoogleCredentialResponse,
                auto_select: false,
                cancel_on_tap_outside: true
              });
              GSI_INITIALIZED_CLIENT_ID = clientId;
            }
            if (wrapper && wrapper.childElementCount === 0) {
              google.accounts.id.renderButton(wrapper, {
                theme: "outline",
                size: "large",
                text: "sign_in_with",
                shape: "rectangular",
                width: 280
              });
            }
          } catch (e) {
            console.error("GIS render error:", e);
          }
        } else if (attempts < 30) {
          attempts++;
          setTimeout(tryRender, 150);
        }
      }
      tryRender();
    }

    function openGoogleConfigModal() {
      document.getElementById("quickGoogleClientId").value = (window.APP_CONFIG && window.APP_CONFIG.google_client_id) || "";
      document.getElementById("quickGoogleAdminPin").value = "";
      document.getElementById("quickGoogleErr").classList.add("hidden");
      document.getElementById("setGoogleClientModal").classList.remove("hidden");
      document.getElementById("setGoogleClientModal").classList.add("flex");
    }

    function closeGoogleConfigModal() {
      document.getElementById("setGoogleClientModal").classList.add("hidden");
      document.getElementById("setGoogleClientModal").classList.remove("flex");
    }

    async function saveQuickGoogleClientId() {
      const clientId = document.getElementById("quickGoogleClientId").value.trim();
      const pin = document.getElementById("quickGoogleAdminPin").value.trim();
      const errEl = document.getElementById("quickGoogleErr");

      if (!pin) {
        errEl.innerText = "Admin PIN is required.";
        errEl.classList.remove("hidden");
        return;
      }

      const res = await fetch("/api/auth/set-google-client-id", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: clientId, pin }),
      });
      const data = await res.json();
      if (data.error) {
        errEl.innerText = data.error;
        errEl.classList.remove("hidden");
        return;
      }

      window.APP_CONFIG.google_client_id = clientId;
      closeGoogleConfigModal();
      initGoogleAuth();
      alert("Google OAuth Client ID saved successfully!");
    }

    const RULE_LABELS = {
      EMI_RATE_PA: "EMI Loan Interest (% p.a.)",
      FLEX_RATE_PM: "Flex Loan Interest (% / month)",
      LATE_SAVINGS_PENALTY: "Late Fine - Monthly Savings (% / missing mo.)",
      LATE_INT_PENALTY: "Late Fine - EMI & Monthly Loan (%)",
      ABSENCE_FINE: "Meeting Absence Fine (₹)",
      FORECLOSURE_PENALTY: "Foreclosure Penalty (%)"
    };

    const now = new Date();
    const todayStr = now.toISOString().split("T")[0];
    document.getElementById("cyclePicker").value = \`\${now.getFullYear()}-\${String(now.getMonth() + 1).padStart(2, "0")}\`;
    const MONTH_NAMES_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let POPOVER_YEAR = now.getFullYear();

    function updateCyclePickerLabel() {
      const val = document.getElementById("cyclePicker").value || "";
      const [y, m] = val.split("-").map(Number);
      const lbl = document.getElementById("cyclePickerLabel");
      if (lbl && y && m) {
        lbl.innerText = \`\${MONTH_NAMES_SHORT[m - 1]} \${y}\`;
        POPOVER_YEAR = y;
      }
    }

    function shiftCycle(delta) {
      const el = document.getElementById("cyclePicker");
      const [y, m] = (el.value || "2027-01").split("-").map(Number);
      const dt = new Date(y, m - 1 + delta, 1);
      el.value = \`\${dt.getFullYear()}-\${String(dt.getMonth() + 1).padStart(2, "0")}\`;
      updateCyclePickerLabel();
      loadApp();
    }

    function renderCyclePopover() {
      const curVal = document.getElementById("cyclePicker").value || "2027-01";
      document.getElementById("cyclePopoverYear").innerText = POPOVER_YEAR;
      document.getElementById("cyclePopoverMonths").innerHTML = MONTH_NAMES_SHORT.map((name, idx) => {
        const ym = \`\${POPOVER_YEAR}-\${String(idx + 1).padStart(2, "0")}\`;
        const isSelected = ym === curVal;
        return \`<button type="button" onclick="selectCycleFromPopover(\${idx + 1})" class="py-1.5 rounded-lg font-bold transition \${isSelected ? 'bg-emerald-600 text-white shadow-sm' : 'bg-slate-50 hover:bg-emerald-50 text-slate-700 hover:text-emerald-800'}">\${name}</button>\`;
      }).join("");
    }

    function toggleCyclePopover() {
      const pop = document.getElementById("cyclePopover");
      if (!pop) return;
      const isHidden = pop.classList.contains("hidden");
      if (isHidden) {
        const [y] = (document.getElementById("cyclePicker").value || "2027-01").split("-").map(Number);
        POPOVER_YEAR = y || now.getFullYear();
        renderCyclePopover();
        pop.classList.remove("hidden");
      } else {
        pop.classList.add("hidden");
      }
    }

    function changePopoverYear(delta) {
      POPOVER_YEAR += delta;
      renderCyclePopover();
    }

    function selectCycleFromPopover(monthNum) {
      const el = document.getElementById("cyclePicker");
      el.value = \`\${POPOVER_YEAR}-\${String(monthNum).padStart(2, "0")}\`;
      updateCyclePickerLabel();
      document.getElementById("cyclePopover").classList.add("hidden");
      loadApp();
    }

    function jumpToStartOrCurrentCycle(mode) {
      const el = document.getElementById("cyclePicker");
      if (mode === "START" && STATE && STATE.settings && STATE.settings.ledger_start_month) {
        el.value = STATE.settings.ledger_start_month;
      } else {
        el.value = \`\${now.getFullYear()}-\${String(now.getMonth() + 1).padStart(2, "0")}\`;
      }
      updateCyclePickerLabel();
      document.getElementById("cyclePopover").classList.add("hidden");
      loadApp();
    }

    document.addEventListener("click", (e) => {
      const container = document.getElementById("cyclePickerContainer");
      const pop = document.getElementById("cyclePopover");
      if (container && pop && !container.contains(e.target)) {
        pop.classList.add("hidden");
      }
    });

    updateCyclePickerLabel();
    document.getElementById("loanStartDate").value = todayStr;
    document.getElementById("prepayDate").value = todayStr;
    document.getElementById("forecloseDate").value = todayStr;
    document.getElementById("exitDate").value = todayStr;
    document.getElementById("bulkCollectionDate").value = todayStr;
    const simAsOfEl = document.getElementById("simAsOfDate");
    if (simAsOfEl) simAsOfEl.value = todayStr;

    async function api(path, method = "GET", body = null) {
      const headers = { "Content-Type": "application/json" };
      if (AUTH_TOKEN) headers["X-Auth-Token"] = AUTH_TOKEN;
      if (ADMIN_PIN) headers["X-Admin-Pin"] = ADMIN_PIN;

      const opts = { method, headers };
      if (body) opts.body = JSON.stringify(body);
      const res = await fetch(path, opts);
      return res.json();
    }

    async function handleGoogleCredentialResponse(response) {
      const res = await fetch("/api/auth/google", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ credential: response.credential }),
      });
      const data = await res.json();
      processAuthResult(data);
    }

    async function loginWithPin() {
      const pin = document.getElementById("pinInput").value;
      const res = await fetch("/api/verify-pin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (data.valid) {
        ADMIN_PIN = pin;
        AUTH_TOKEN = data.token;
        CURRENT_ROLE = "ADMIN";
        sessionStorage.setItem("pragati_pin", pin);
        sessionStorage.setItem("pragati_auth_token", data.token);
        sessionStorage.setItem("pragati_role", "ADMIN");
        const authEl = document.getElementById("authModal");
        authEl.classList.add("hidden");
        authEl.classList.remove("flex");
        loadApp();
      } else {
        const err = document.getElementById("authErr");
        err.innerText = data.error || "Invalid Admin PIN";
        err.classList.remove("hidden");
      }
    }

    function processAuthResult(data) {
      if (data.error) {
        const err = document.getElementById("authErr");
        err.innerText = data.error;
        err.classList.remove("hidden");
        return;
      }

      if (data.authenticated && !data.approved) {
        const authEl = document.getElementById("authModal");
        authEl.classList.add("hidden");
        authEl.classList.remove("flex");
        document.getElementById("pendingEmailLabel").innerText = data.email;
        const pendEl = document.getElementById("pendingApprovalModal");
        pendEl.classList.remove("hidden");
        pendEl.classList.add("flex");
        return;
      }

      if (data.authenticated && data.approved) {
        AUTH_TOKEN = data.token;
        CURRENT_ROLE = data.role;
        sessionStorage.setItem("pragati_auth_token", data.token);
        sessionStorage.setItem("pragati_role", data.role);
        const authEl = document.getElementById("authModal");
        authEl.classList.add("hidden");
        authEl.classList.remove("flex");
        const pendEl = document.getElementById("pendingApprovalModal");
        pendEl.classList.add("hidden");
        pendEl.classList.remove("flex");
        loadApp();
      }
    }

    async function checkApprovalStatus() {
      const email = document.getElementById("pendingEmailLabel").innerText;
      if (!email) return;
      const res = await fetch("/api/auth/check-status", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const data = await res.json();
      if (data.approved) {
        alert("Your Google account has been approved by the Administrator! Please click 'Sign in with Google' to enter.");
        document.getElementById("pendingApprovalModal").classList.add("hidden");
        document.getElementById("pendingApprovalModal").classList.remove("flex");
        document.getElementById("authModal").classList.remove("hidden");
        document.getElementById("authModal").classList.add("flex");
      } else {
        alert("Your Google account is still awaiting approval by the administrator.");
      }
    }

    async function logout() {
      await api("/api/auth/logout", "POST");
      sessionStorage.clear();
      AUTH_TOKEN = "";
      ADMIN_PIN = "";
      CURRENT_ROLE = "";
      window.location.reload();
    }

    function setLoginMode(mode, skipHistory = false) {
      const isAdmin = mode === "admin";
      const badge = document.getElementById("authModeBadge");
      const title = document.getElementById("authTitle");
      const sub = document.getElementById("authSubtitle");
      const adminSec = document.getElementById("adminLoginSection");
      const memFoot = document.getElementById("memberLoginFooter");
      const admFoot = document.getElementById("adminLoginFooter");
      const errEl = document.getElementById("authErr");
      if (errEl) errEl.classList.add("hidden");

      if (isAdmin) {
        if (badge) {
          badge.innerText = "Administrator Access";
          badge.className = "text-[10px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-emerald-100 text-emerald-800";
        }
        if (title) title.innerText = "Pragati Ledger — Admin Login";
        if (sub) sub.innerText = "Sign in with Admin Google account or Admin Password";
        if (adminSec) adminSec.classList.remove("hidden");
        const cfgBtnRow = document.getElementById("googleConfigBtnRow");
        if (cfgBtnRow) cfgBtnRow.classList.remove("hidden");
        if (memFoot) memFoot.classList.add("hidden");
        if (admFoot) admFoot.classList.remove("hidden");
        if (!skipHistory && window.location.pathname !== "/admin") {
          window.history.replaceState({}, "", "/admin");
        }
      } else {
        if (badge) {
          badge.innerText = "Member Portal";
          badge.className = "text-[10px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-indigo-100 text-indigo-800";
        }
        if (title) title.innerText = "Pragati Ledger — Member Login";
        if (sub) sub.innerText = "Sign in with your approved Google account";
        if (adminSec) adminSec.classList.add("hidden");
        const cfgBtnRow = document.getElementById("googleConfigBtnRow");
        if (cfgBtnRow) cfgBtnRow.classList.add("hidden");
        if (memFoot) memFoot.classList.remove("hidden");
        if (admFoot) admFoot.classList.add("hidden");
        if (!skipHistory && window.location.pathname === "/admin") {
          window.history.replaceState({}, "", "/");
        }
      }
    }

    const urlParams = new URLSearchParams(window.location.search);
    const initialMode = (window.location.pathname === "/admin" || urlParams.get("login") === "admin") ? "admin" : "member";
    setLoginMode(initialMode, true);

    initGoogleAuth();
    if (AUTH_TOKEN || ADMIN_PIN) {
      const authEl = document.getElementById("authModal");
      authEl.classList.add("hidden");
      authEl.classList.remove("flex");
      loadApp();
    }

    let INITIAL_CYCLE_SYNCED = false;

    async function loadApp() {
      const cycleEl = document.getElementById("cyclePicker");
      const cycle = cycleEl.value;
      const asOfEl = document.getElementById("simAsOfDate");
      const asOfParam = (asOfEl && asOfEl.value) ? \`&as_of=\${asOfEl.value}\` : "";
      STATE = await api(\`/api/dashboard?cycle=\${cycle}\${asOfParam}\`);

      if (STATE.error) {
        if (STATE.error.includes("Unauthorized") || STATE.error.includes("Pending Approval")) {
          sessionStorage.clear();
          const authEl = document.getElementById("authModal");
          authEl.classList.remove("hidden");
          authEl.classList.add("flex");
        }
        return alert(STATE.error);
      }

      if (!INITIAL_CYCLE_SYNCED) {
        INITIAL_CYCLE_SYNCED = true;
        const startMo = STATE.settings && STATE.settings.ledger_start_month;
        if (startMo && startMo > cycle) {
          cycleEl.value = startMo;
          updateCyclePickerLabel();
          return loadApp();
        }
      }
      updateCyclePickerLabel();

      document.getElementById("groupTitle").innerText = STATE.settings.group_name;

      if (STATE.role === "MEMBER") {
        renderMemberPortal(STATE);
      } else {
        renderAdminDashboard(STATE);
      }
    }

    // ------------------------------------------------------------------------
    // MEMBER VIEW RENDERER (Read-Only)
    // ------------------------------------------------------------------------
    function renderMemberPortal(data) {
      document.getElementById("adminMainView").classList.add("hidden");
      document.getElementById("adminNav").classList.add("hidden");
      document.getElementById("btnEmailAlerts").classList.add("hidden");
      document.getElementById("memberPortalView").classList.remove("hidden");

      document.getElementById("userRoleBadge").innerText = "Member";
      document.getElementById("userRoleBadge").className = "text-[10px] bg-indigo-900 text-indigo-200 px-2 py-0.5 rounded font-bold uppercase tracking-wider";
      document.getElementById("userNameLabel").innerText = \`\${data.myProfile.member.name} (\${data.myProfile.member.email})\`;

      const p = data.myProfile;
      document.getElementById("memKpiSavings").innerText = "₹" + p.savings.total_accumulated_savings.toLocaleString("en-IN");
      document.getElementById("memKpiSavingsSub").innerText = \`Historical: ₹\${p.savings.historical_savings.toLocaleString("en-IN")}\`;
      document.getElementById("memKpiBorrowCap").innerText = "₹" + p.savings.max_loan_allowed.toLocaleString("en-IN");
      document.getElementById("memKpiLoans").innerText = "₹" + p.activeLoansBalance.toLocaleString("en-IN");
      document.getElementById("memKpiLoansCount").innerText = \`\${p.activeLoansCount} Active Loan(s)\`;
      document.getElementById("memKpiProfit").innerText = "+₹" + p.profitShare.toLocaleString("en-IN");

      document.getElementById("memDemandCycle").innerText = data.cycle;
      const memMeetLbl = document.getElementById("memMeetingDateLabel");
      if (memMeetLbl) memMeetLbl.innerText = p.meetingDateForCycle || data.meetingDateForCycle || \`\${data.cycle}-15\`;

      if (p.currentCycleDemand) {
        const d = p.currentCycleDemand;
        const savBal = Math.max(0, (d.saving_due || 0) - (d.saving_paid || 0));
        const prinBal = Math.max(0, (d.loan_principal_due || 0) - (d.loan_principal_paid || 0));
        const intBal = Math.max(0, (d.loan_interest_due || 0) - (d.loan_interest_paid || 0));
        const penBal = Math.max(0, (d.late_penalty_due || 0) - (d.late_penalty_paid || 0));
        const absBal = Math.max(0, (d.absence_fine_due || 0) - (d.absence_fine_paid || 0));
        const netBal = savBal + prinBal + intBal + penBal + absBal;

        document.getElementById("memDueSav").innerText = "₹" + (d.saving_due || 0).toLocaleString("en-IN");
        document.getElementById("memPaidSavSub").innerText = \`Paid: ₹\${(d.saving_paid || 0).toLocaleString("en-IN")}\`;
        document.getElementById("memDuePrin").innerText = "₹" + (d.loan_principal_due || 0).toLocaleString("en-IN");
        document.getElementById("memPaidPrinSub").innerText = \`Paid: ₹\${(d.loan_principal_paid || 0).toLocaleString("en-IN")}\`;
        document.getElementById("memDueInt").innerText = "₹" + (d.loan_interest_due || 0).toLocaleString("en-IN");
        document.getElementById("memPaidIntSub").innerText = \`Paid: ₹\${(d.loan_interest_paid || 0).toLocaleString("en-IN")}\`;
        document.getElementById("memDuePen").innerText = "₹" + (d.late_penalty_due || 0).toLocaleString("en-IN");
        document.getElementById("memPaidPenSub").innerText = \`Paid: ₹\${(d.late_penalty_paid || 0).toLocaleString("en-IN")}\`;
        document.getElementById("memDueAtt").innerText = d.attended ? "✅ Present (₹0)" : \`❌ Absent (₹\${d.absence_fine_due || 0})\`;
        document.getElementById("memDueAtt").className = d.attended ? "text-emerald-700" : "text-red-600";
        document.getElementById("memPaidAbsSub").innerText = \`Paid: ₹\${(d.absence_fine_paid || 0).toLocaleString("en-IN")}\`;
        document.getElementById("memNetBalanceDue").innerText = "₹" + netBal.toLocaleString("en-IN");

        const stEl = document.getElementById("memDueStatus");
        stEl.innerText = d.status;
        stEl.className = \`text-xs font-bold px-2.5 py-1 rounded-full \${d.status === 'PAID' ? 'bg-emerald-100 text-emerald-800' : (d.status === 'PARTIAL' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800')}\`;

        // Populate Itemized Breakup Table
        const itemRows = [
          { label: "Monthly Savings (M/S)", due: d.saving_due || 0, paid: d.saving_paid || 0, bal: savBal, note: "Regular monthly club contribution" },
          { label: "EMI / Loan Principal", due: d.loan_principal_due || 0, paid: d.loan_principal_paid || 0, bal: prinBal, note: "Scheduled monthly EMI principal" },
          { label: "Loan Interest", due: d.loan_interest_due || 0, paid: d.loan_interest_paid || 0, bal: intBal, note: d.applied_interest_rate_info || "EMI + 1% Flex monthly interest" },
          { label: "Late Payment Fine / Penalty", due: d.late_penalty_due || 0, paid: d.late_penalty_paid || 0, bal: penBal, note: (d.pending_fine_info && d.pending_fine_info.pendingMonthsCount > 0) ? \`Calculated across \${d.pending_fine_info.pendingMonthsCount} overdue month(s)\` : "No overdue penalty" },
          { label: "Meeting Absence Fine (A/F)", due: d.absence_fine_due || 0, paid: d.absence_fine_paid || 0, bal: absBal, note: d.attended ? "Marked Present at meeting" : "Marked Absent at meeting" },
        ];
        const totalDue = itemRows.reduce((s, r) => s + r.due, 0);
        const totalPaid = itemRows.reduce((s, r) => s + r.paid, 0);

        document.getElementById("memItemizedBody").innerHTML = itemRows.map(r => \`<tr>
          <td class="px-3 py-2 font-semibold text-slate-800">\${r.label}</td>
          <td class="px-3 py-2 text-right">₹\${r.due.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right text-emerald-700">₹\${r.paid.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right font-bold \${r.bal > 0 ? 'text-red-600' : 'text-slate-500'}">₹\${r.bal.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-slate-500">\${r.note}</td>
        </tr>\`).join("") + \`<tr class="bg-emerald-50/70 font-black text-slate-900">
          <td class="px-3 py-2.5">Total for \${data.cycle}</td>
          <td class="px-3 py-2.5 text-right">₹\${totalDue.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2.5 text-right text-emerald-800">₹\${totalPaid.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2.5 text-right text-red-700">₹\${netBal.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2.5 text-[11px] font-medium">\${d.paid_date ? 'Paid on ' + d.paid_date : 'Due on ' + (p.meetingDateForCycle || data.cycle + '-15')}</td>
        </tr>\`;

        // Pending-Months Fine Calculation Table
        const pInfo = d.pending_fine_info;
        const pWrap = document.getElementById("memPendingFineCalcWrap");
        if (pInfo && pInfo.breakdown && pInfo.breakdown.length > 0) {
          pWrap.classList.remove("hidden");
          document.getElementById("memPendingFineCalcBody").innerHTML = pInfo.breakdown.map(b => \`<tr>
            <td class="px-3 py-2 font-bold text-slate-900">\${b.cycle_month}\${b.is_current_cycle ? ' (Current)' : \` (\${b.months_overdue} mo)\`}</td>
            <td class="px-3 py-2 text-slate-600">\${b.meeting_date || '-'}</td>
            <td class="px-3 py-2 text-right">₹\${b.saving_pending.toLocaleString("en-IN")}</td>
            <td class="px-3 py-2 text-right text-amber-800 font-semibold">₹\${b.savings_fine.toLocaleString("en-IN")} (\${b.savings_pct}%)</td>
            <td class="px-3 py-2 text-right">₹\${(b.principal_pending + b.interest_pending).toLocaleString("en-IN")}</td>
            <td class="px-3 py-2 text-right text-amber-800 font-semibold">₹\${b.loan_fine.toLocaleString("en-IN")} (\${b.loan_pct}%)</td>
            <td class="px-3 py-2 text-right font-black text-red-700">₹\${b.fine.toLocaleString("en-IN")}</td>
          </tr>\`).join("");
        } else {
          pWrap.classList.add("hidden");
        }
      }

      // All Months Ledger History Table
      const hist = p.ledgerHistory || [];
      document.getElementById("memAllMonthsBody").innerHTML = hist.length === 0
        ? \`<tr><td colspan="9" class="px-4 py-3 text-center text-slate-400">No monthly ledger history yet.</td></tr>\`
        : hist.map(r => {
          const rDue = (r.saving_due || 0) + (r.loan_principal_due || 0) + (r.loan_interest_due || 0) + (r.late_penalty_due || 0) + (r.absence_fine_due || 0);
          const rPaid = (r.saving_paid || 0) + (r.loan_principal_paid || 0) + (r.loan_interest_paid || 0) + (r.late_penalty_paid || 0) + (r.absence_fine_paid || 0);
          const rBal = Math.max(0, rDue - rPaid);
          const badge = r.status === "PAID" ? "bg-emerald-100 text-emerald-800" : (r.status === "PARTIAL" ? "bg-amber-100 text-amber-800" : "bg-red-100 text-red-800");
          return \`<tr class="\${r.status !== 'PAID' ? 'bg-amber-50/30' : ''}">
            <td class="px-3 py-2 font-bold text-slate-900">\${r.cycle_month}</td>
            <td class="px-2 py-2 text-center">\${r.attended ? '✅ Present' : '❌ Absent'}</td>
            <td class="px-2 py-2 text-right">₹\${r.saving_paid || 0}/\${r.saving_due || 0}</td>
            <td class="px-2 py-2 text-right">₹\${r.loan_principal_paid || 0}/\${r.loan_principal_due || 0}</td>
            <td class="px-2 py-2 text-right">₹\${r.loan_interest_paid || 0}/\${r.loan_interest_due || 0}</td>
            <td class="px-2 py-2 text-right text-amber-800 font-semibold">₹\${r.late_penalty_paid || 0}/\${r.late_penalty_due || 0}</td>
            <td class="px-2 py-2 text-right text-red-700">₹\${r.absence_fine_paid || 0}/\${r.absence_fine_due || 0}</td>
            <td class="px-3 py-2 text-right font-black \${rBal > 0 ? 'text-red-600' : 'text-emerald-700'}">₹\${rBal.toLocaleString("en-IN")}</td>
            <td class="px-3 py-2 text-center"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold \${badge}">\${r.status}</span></td>
          </tr>\`;
        }).join("");

      document.getElementById("memLoanCountBadge").innerText = \`\${p.loans.length} Loan(s)\`;
      document.getElementById("memLoansBody").innerHTML = p.loans.length === 0
        ? \`<tr><td colspan="7" class="px-4 py-4 text-center text-slate-400">You currently have no active or historical loans.</td></tr>\`
        : p.loans.map(l => \`<tr>
          <td class="px-4 py-3 font-semibold text-slate-900">\${l.loan_type === 'EMI' ? 'Term EMI' : 'Flex Loan'}</td>
          <td class="px-3 py-3 text-slate-500">\${l.start_date}</td>
          <td class="px-3 py-3 text-right">₹\${l.principal_amount.toLocaleString("en-IN")}</td>
          <td class="px-3 py-3 text-right font-bold text-amber-700">₹\${l.outstanding_principal.toLocaleString("en-IN")}</td>
          <td class="px-3 py-3 text-right font-medium">\${l.loan_type === 'EMI' ? '₹' + l.emi_amount.toLocaleString("en-IN") + '/mo' : 'Flex Interest'}</td>
          <td class="px-3 py-3 text-right">\${l.interest_rate}%\${l.loan_type === 'EMI' ? 'pa' : 'pm'}</td>
          <td class="px-4 py-3 text-center"><span class="px-2 py-0.5 rounded text-xs font-bold \${l.status === 'ACTIVE' ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-100 text-slate-700'}">\${l.status}</span></td>
        </tr>\`).join("");

      const c = p.clubSummary;
      document.getElementById("memClubCollected").innerText = "₹" + c.totalCollectedToday.toLocaleString("en-IN");
      document.getElementById("memClubCash").innerText = "₹" + c.cashInHand.toLocaleString("en-IN");
      document.getElementById("memClubLoans").innerText = "₹" + c.activeLoansPrincipal.toLocaleString("en-IN");
      document.getElementById("memClubMembers").innerText = \`\${c.activeMembersCount} Members\`;

      const rzpConfigured = Boolean(data.settings && data.settings.razorpay_key_id && data.settings.razorpay_key_id.trim());
      const btnOnlinePay = document.getElementById("btnMemberPayOnline");
      const offNotice = document.getElementById("memOfflineNotice");
      const reqCard = document.getElementById("memPaymentRequestsCard");
      if (rzpConfigured) {
        if (btnOnlinePay) btnOnlinePay.classList.remove("hidden");
        if (offNotice) offNotice.classList.add("hidden");
        if (reqCard) reqCard.classList.remove("hidden");
      } else {
        if (btnOnlinePay) btnOnlinePay.classList.add("hidden");
        if (offNotice) offNotice.classList.remove("hidden");
        if (reqCard) reqCard.classList.add("hidden");
      }

      // My Submitted Payment Requests
      const reqs = p.myPaymentRequests || [];
      const reqBody = document.getElementById("memPaymentRequestsBody");
      if (reqBody) {
        reqBody.innerHTML = reqs.length === 0
          ? \`<tr><td colspan="6" class="px-4 py-3 text-center text-slate-400">No payment submissions yet.</td></tr>\`
          : reqs.map(pr => {
            const badge = pr.status === "APPROVED" ? "bg-emerald-100 text-emerald-800"
              : (pr.status === "REJECTED" ? "bg-red-100 text-red-800" : "bg-amber-100 text-amber-800");
            return \`<tr>
              <td class="px-4 py-2 font-bold text-slate-900">\${pr.cycle_month}</td>
              <td class="px-3 py-2 font-semibold">\${pr.payment_mode}</td>
              <td class="px-3 py-2 font-mono text-slate-700">\${pr.reference_id || pr.razorpay_payment_id || '-'}</td>
              <td class="px-3 py-2 text-right font-bold">₹\${Number(pr.amount || 0).toLocaleString("en-IN")}</td>
              <td class="px-3 py-2 text-center"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold \${badge}">\${pr.status}</span></td>
              <td class="px-4 py-2 text-slate-500">\${pr.review_notes || pr.notes || '-'}</td>
            </tr>\`;
          }).join("");
      }
    }

    function toggleMemberDuesDetails() {
      const panel = document.getElementById("memDetailedBreakupPanel");
      const btn = document.getElementById("btnToggleMemDetails");
      if (!panel) return;
      const isHidden = panel.classList.contains("hidden");
      if (isHidden) {
        panel.classList.remove("hidden");
        if (btn) btn.innerText = "▲ Hide Detailed Breakup";
      } else {
        panel.classList.add("hidden");
        if (btn) btn.innerText = "📊 View Detailed Breakup";
      }
    }

    // ------------------------------------------------------------------------
    // ADMIN DASHBOARD RENDERER (Full Controls)
    // ------------------------------------------------------------------------
    function renderAdminDashboard(data) {
      try {
        document.getElementById("memberPortalView").classList.add("hidden");
      document.getElementById("adminMainView").classList.remove("hidden");
      document.getElementById("adminNav").classList.remove("hidden");
      document.getElementById("btnEmailAlerts").classList.remove("hidden");

      document.getElementById("userRoleBadge").innerText = "Administrator";
      document.getElementById("userRoleBadge").className = "text-[10px] bg-emerald-950 text-emerald-200 px-2 py-0.5 rounded font-bold uppercase tracking-wider";
      document.getElementById("userNameLabel").innerText = "Full Control";

      const lblSavingAmt = document.getElementById("labelSavingAmt");
      if (lblSavingAmt) lblSavingAmt.innerText = (Number(data.settings?.monthly_saving_amount) || 0).toLocaleString("en-IN");
      const lblMaxSavingsPct = document.getElementById("labelMaxSavingsPct");
      if (lblMaxSavingsPct) lblMaxSavingsPct.innerText = data.settings?.max_loan_savings_pct || 200;
      const lblCycle = document.getElementById("ledgerCycleLabel");
      if (lblCycle) lblCycle.innerText = data.cycle || "";
      const lblMeet = document.getElementById("ledgerMeetingDateLabel");
      if (lblMeet) lblMeet.innerText = data.meetingDateForCycle || \`\${data.cycle}-15\`;

      const simStatusBadge = document.getElementById("simAsOfStatusBadge");
      if (simStatusBadge && data.asOfDate && data.meetingDateForCycle) {
        const isPast = data.asOfDate > data.meetingDateForCycle;
        simStatusBadge.innerText = isPast
          ? \`Past Due (\${data.asOfDate} > \${data.meetingDateForCycle}) — Late Fines Active\`
          : \`On/Before Due Date (\${data.asOfDate} ≤ \${data.meetingDateForCycle}) — No Current-Mo. Fine\`;
        simStatusBadge.className = isPast
          ? "px-2 py-0.5 rounded-full text-[11px] font-bold bg-amber-100 text-amber-900"
          : "px-2 py-0.5 rounded-full text-[11px] font-bold bg-emerald-100 text-emerald-800";
      }

      const sum = data.summary;
      document.getElementById("kpiTotalCollected").innerText = "₹" + sum.totalCollectedToday.toLocaleString("en-IN");
      document.getElementById("kpiCollectedSub").innerText = \`Savings: ₹\${sum.totalMemberSavings.toLocaleString("en-IN")} • Profit: ₹\${sum.earnedIncome.toLocaleString("en-IN")}\`;
      document.getElementById("kpiCash").innerText = "₹" + sum.cashInHand.toLocaleString("en-IN");
      document.getElementById("kpiLoans").innerText = "₹" + sum.activeLoansPrincipal.toLocaleString("en-IN");
      document.getElementById("kpiLoansCount").innerText = \`\${data.loans.length} Active Loans\`;
      document.getElementById("kpiProfit").innerText = "₹" + sum.earnedIncome.toLocaleString("en-IN");
      document.getElementById("kpiCorpusTotal").innerText = \`Total Net Worth: ₹\${sum.totalGroupNetWorth.toLocaleString("en-IN")}\`;

      if (sum.pendingApprovalsCount > 0) {
        const badge = document.getElementById("pendingBadgeCount");
        badge.innerText = sum.pendingApprovalsCount;
        badge.classList.remove("hidden");
      } else {
        document.getElementById("pendingBadgeCount").classList.add("hidden");
      }

      const rAct = data.activeRulesForCycle;
      document.getElementById("bannerCycle").innerText = data.cycle;
      document.getElementById("bannerRulesText").innerText =
        \`EMI: \${rAct.EMI_RATE_PA}% p.a. | Flex: \${rAct.FLEX_RATE_PM}% p.m. | Savings Late Fine: \${rAct.LATE_SAVINGS_PENALTY}%/mo | Loan Late Fine: \${rAct.LATE_INT_PENALTY}% | Absence Fine: ₹\${rAct.ABSENCE_FINE} | Foreclosure: \${rAct.FORECLOSURE_PENALTY}%\`;

      const s = data.settings;
      document.getElementById("cfgName").value = s.group_name;
      document.getElementById("cfgSaving").value = s.monthly_saving_amount;
      document.getElementById("cfgMaxSavingsPct").value = s.max_loan_savings_pct || 200;
      document.getElementById("cfgExitMode").value = s.exit_profit_share_mode || "EQUAL";
      if (s.google_client_id) {
        document.getElementById("cfgGoogleClientId").value = s.google_client_id;
      } else if (window.APP_CONFIG && window.APP_CONFIG.google_client_id) {
        document.getElementById("cfgGoogleClientId").value = window.APP_CONFIG.google_client_id;
      } else {
        document.getElementById("cfgGoogleClientId").value = "";
      }
      document.getElementById("cfgAdminEmail").value = s.admin_email || "";
      document.getElementById("cfgEmiMax").value = s.emi_loan_max;
      document.getElementById("cfgFlexMax").value = s.flex_loan_max;
      document.getElementById("cfgAdj").value = s.opening_corpus_adjustment;
      document.getElementById("cfgPin").value = s.admin_pin;
      const cfgStartEl = document.getElementById("cfgLedgerStartMonth");
      if (cfgStartEl) cfgStartEl.value = s.ledger_start_month || "2027-01";
      const cfgRzpEl = document.getElementById("cfgRazorpayKeyId");
      if (cfgRzpEl) cfgRzpEl.value = s.razorpay_key_id || "";

      // Admin Payment Verification Queue
      const payReqs = data.pendingPaymentRequests || [];
      const payBanner = document.getElementById("pendingPaymentReqBanner");
      if (payBanner) {
        if (payReqs.length > 0) {
          payBanner.classList.remove("hidden");
          document.getElementById("pendingPayReqCount").innerText = payReqs.length;
          document.getElementById("pendingPayReqList").innerHTML = payReqs.map(pr => \`<div class="bg-white p-3 rounded-xl border border-indigo-200 shadow-sm flex flex-wrap items-center justify-between gap-2 text-xs">
            <div class="min-w-0">
              <div class="font-bold text-slate-900">\${pr.member_name} &bull; <span class="text-emerald-800">₹\${Number(pr.amount || 0).toLocaleString("en-IN")}</span></div>
              <div class="text-[11px] text-slate-600 font-mono">[\${pr.cycle_month}] \${pr.payment_mode} • Ref: <b>\${pr.reference_id || pr.razorpay_payment_id || 'Cash'}</b></div>
              \${pr.notes ? \`<div class="text-[10px] text-slate-400 truncate">\${pr.notes}</div>\` : ''}
            </div>
            <div class="flex items-center gap-1.5 shrink-0">
              <button onclick="reviewPaymentRequest(\${pr.id}, 'APPROVE')" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-[11px] px-2.5 py-1 rounded-lg shadow-sm">
                ✅ Verify &amp; Approve
              </button>
              <button onclick="reviewPaymentRequest(\${pr.id}, 'REJECT')" class="bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 font-bold text-[11px] px-2 py-1 rounded-lg">
                Reject
              </button>
            </div>
          </div>\`).join("");
        } else {
          payBanner.classList.add("hidden");
        }
      }
      const histStartEl = document.getElementById("histStartMonth");
      if (histStartEl) histStartEl.value = s.ledger_start_month || "2027-01";
      const histOpenEl = document.getElementById("histOpeningCash");
      if (histOpenEl) histOpenEl.value = s.opening_corpus_adjustment || 0;

      if (data.tallySummary) {
        const ts = data.tallySummary;
        const elLbl = document.getElementById("tallyCycleLabel");
        if (elLbl) elLbl.innerText = data.cycle;
        document.getElementById("tallySav").innerText = "₹" + ts.cycleSavingPaid.toLocaleString("en-IN");
        document.getElementById("tallyEmi").innerText = "₹" + ts.cyclePrinPaid.toLocaleString("en-IN");
        document.getElementById("tallyLoanRepay").innerText = "₹" + ts.cycleLoanRepayPaid.toLocaleString("en-IN");
        document.getElementById("tallyInt").innerText = "₹" + ts.cycleIntPaid.toLocaleString("en-IN");
        document.getElementById("tallyPen").innerText = "₹" + ts.cyclePenPaid.toLocaleString("en-IN");
        document.getElementById("tallyAbs").innerText = "₹" + ts.cycleAbsPaid.toLocaleString("en-IN");
        document.getElementById("tallyTotalColl").innerText = "₹" + ts.cycleTotalCollection.toLocaleString("en-IN");
        document.getElementById("tallyOldBal").innerText = "₹" + ts.openingCashBalance.toLocaleString("en-IN");
        document.getElementById("tallyGrossCash").innerText = "₹" + ts.grossAvailableCash.toLocaleString("en-IN");
        document.getElementById("tallyNewLoans").innerText = "₹" + ts.cycleNewLoansIssued.toLocaleString("en-IN");
        document.getElementById("tallyClosingCash").innerText = "₹" + ts.closingCashBalance.toLocaleString("en-IN");
        recalcDenominationTally();
      }

      const curDay = s.meeting_day || 15;
      const curEff = s.meeting_day_effective_from || "2015-01";
      const meetBadge = document.getElementById("cfgMeetingDayCurrentBadge");
      if (meetBadge) meetBadge.innerText = \`Active: \${curDay}th (from \${curEff})\`;
      const meetDayInput = document.getElementById("cfgMeetingDay");
      if (meetDayInput) meetDayInput.value = curDay;
      const meetEffInput = document.getElementById("cfgMeetingEffectiveFrom");
      if (meetEffInput) {
        const nextMo = new Date(now.getFullYear(), now.getMonth() + 1, 1);
        const nextMoStr = \`\${nextMo.getFullYear()}-\${String(nextMo.getMonth() + 1).padStart(2, "0")}\`;
        meetEffInput.min = nextMoStr;
        if (!meetEffInput.value || meetEffInput.value < nextMoStr) meetEffInput.value = nextMoStr;
      }

      if (s.google_client_id) {
        window.APP_CONFIG.google_client_id = s.google_client_id;
      }
      initGoogleAuth();

      // Rates Table
      document.getElementById("ratesBody").innerHTML = data.rateSchedules.map(rt => {
        const isCurrent = rt.effective_from <= data.cycleDate && (!rt.effective_to || rt.effective_to >= data.cycleDate);
        return \`<tr class="\${isCurrent ? 'bg-emerald-50/60' : ''}">
          <td class="px-4 py-2.5 font-medium">
            \${RULE_LABELS[rt.rule_type] || rt.rule_type}
            \${isCurrent ? '<span class="ml-1.5 text-[10px] bg-emerald-100 text-emerald-800 px-1.5 py-0.5 rounded font-bold">ACTIVE IN CYCLE</span>' : ''}
          </td>
          <td class="px-3 py-2.5 text-right font-bold">\${rt.rule_type === 'ABSENCE_FINE' ? '₹' + rt.rate_value : rt.rate_value + '%'}</td>
          <td class="px-3 py-2.5">\${rt.effective_from}</td>
          <td class="px-3 py-2.5">\${rt.effective_to || '<span class="text-emerald-700 font-medium">Open-Ended</span>'}</td>
          <td class="px-3 py-2.5 text-slate-500 text-xs">\${rt.notes || '-'}</td>
          <td class="px-4 py-2.5 text-right space-x-2">
            <button onclick="editRateRule(\${rt.id})" class="text-indigo-600 text-xs font-semibold hover:underline">Edit</button>
            <button onclick="deleteRateRule(\${rt.id})" class="text-red-600 text-xs hover:underline">Delete</button>
          </td>
        </tr>\`;
      }).join("");

      // Attendance & Fine Summary Counters
      let presentCnt = 0, absentCnt = 0, absFineDueSum = 0, absFinePaidSum = 0, lateFineDueSum = 0, lateFinePaidSum = 0;

      // Ledger Table (with Multi-Select Checkboxes & Attendance Monitoring)
      document.getElementById("ledgerBody").innerHTML = data.ledger.map(r => {
        if (r.attended) presentCnt++; else absentCnt++;
        absFineDueSum += (r.absence_fine_due || 0);
        absFinePaidSum += (r.absence_fine_paid || 0);
        lateFineDueSum += (r.late_penalty_due || 0);
        lateFinePaidSum += (r.late_penalty_paid || 0);

        const due = r.saving_due + r.loan_principal_due + r.loan_interest_due + r.late_penalty_due + r.absence_fine_due;
        const paid = r.saving_paid + r.loan_principal_paid + r.loan_interest_paid + r.late_penalty_paid + r.absence_fine_paid;
        const balance = due - paid;
        const badge = r.status === "PAID" ? "bg-emerald-100 text-emerald-800" : (r.status === "PARTIAL" ? "bg-amber-100 text-amber-800" : "bg-red-100 text-red-800");
        const isChecked = selectedLedgerIds.has(r.id);

        const totalFineDue = (r.late_penalty_due || 0) + (r.absence_fine_due || 0);
        const totalFinePaid = (r.late_penalty_paid || 0) + (r.absence_fine_paid || 0);
        const pendingInfo = r.pending_fine_info;
        const fineSubParts = [];
        if (r.absence_fine_due > 0) fineSubParts.push(\`Abs: ₹\${r.absence_fine_due}\`);
        if (r.late_penalty_due > 0) {
          const pCount = pendingInfo && pendingInfo.pendingMonthsCount > 0 ? \` (\${pendingInfo.pendingMonthsCount} pend. mo.)\` : '';
          fineSubParts.push(\`Late: ₹\${r.late_penalty_due}\${pCount}\`);
        }

        return \`<tr class="\${isChecked ? 'bg-emerald-50/50' : ''}">
          <td class="px-3 py-3 text-center">
            <input type="checkbox" class="ledger-checkbox w-4 h-4 accent-emerald-600 rounded cursor-pointer" value="\${r.id}" \${isChecked ? 'checked' : ''} onchange="onLedgerCheckChange(\${r.id}, this.checked)" />
          </td>
          <td class="px-4 py-3 font-semibold text-slate-900">\${r.member_name}</td>
          <td class="px-3 py-3 text-center">
            <button onclick="markAttendance(\${r.id}, \${r.attended ? 0 : 1})" title="Click to toggle Present / Absent for \${r.cycle_month}" class="px-2.5 py-1 rounded-full text-xs font-bold border transition \${r.attended ? 'bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border-emerald-200' : 'bg-red-50 hover:bg-red-100 text-red-700 border-red-200'}">
              \${r.attended ? '✅ Present' : \`❌ Absent (₹\${r.absence_fine_due})\`}
            </button>
          </td>
          <td class="px-3 py-3 text-right">₹\${r.saving_paid}/\${r.saving_due}</td>
          <td class="px-3 py-3 text-right">₹\${r.loan_principal_paid}/\${r.loan_principal_due}</td>
          <td class="px-3 py-3 text-right">
            ₹\${r.loan_interest_paid}/\${r.loan_interest_due}
            \${r.applied_interest_rate_info ? \`<div class="text-[10px] text-slate-400">\${r.applied_interest_rate_info}</div>\` : ''}
          </td>
          <td class="px-3 py-3 text-right font-medium">
            <div>₹\${totalFinePaid}/\${totalFineDue}</div>
            \${fineSubParts.length ? \`<div class="text-[10px] text-amber-700">\${fineSubParts.join(' • ')}</div>\` : ''}
          </td>
          <td class="px-3 py-3 text-right font-bold \${balance > 0 ? 'text-red-600' : 'text-emerald-700'}">₹\${balance}</td>
          <td class="px-3 py-3 text-center"><span class="px-2.5 py-0.5 rounded-full text-xs font-bold \${badge}">\${r.status}</span></td>
          <td class="px-4 py-3 text-right"><button onclick="openPayModal(\${r.id})" class="bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 px-2.5 py-1 rounded text-xs font-bold">Collect / Edit</button></td>
        </tr>\`;
      }).join("");

      const elPres = document.getElementById("attPresentCount");
      if (elPres) elPres.innerText = presentCnt;
      const elAbs = document.getElementById("attAbsentCount");
      if (elAbs) elAbs.innerText = absentCnt;
      const elAbsFine = document.getElementById("attAbsFineSummary");
      if (elAbsFine) elAbsFine.innerText = \`₹\${absFinePaidSum.toLocaleString("en-IN")} / ₹\${absFineDueSum.toLocaleString("en-IN")}\`;
      const elLateFine = document.getElementById("attLateFineSummary");
      if (elLateFine) elLateFine.innerText = \`₹\${lateFinePaidSum.toLocaleString("en-IN")} / ₹\${lateFineDueSum.toLocaleString("en-IN")}\`;

      updateBulkActionBar();

      // Loan Member Select
      document.getElementById("loanMember").innerHTML = data.members.map(m => \`<option value="\${m.id}">\${m.name}</option>\`).join("");
      onSelectedLoanMemberChange();
      onLoanTypeChange();

      // Show Seed Button if empty
      const seedBtn = document.getElementById("btnSeed12");
      if (data.members.length === 0 && data.exitedMembers.length === 0) {
        seedBtn.classList.remove("hidden");
      } else {
        seedBtn.classList.add("hidden");
      }

      // Filter Pending vs Approved Members
      const pendingMembers = data.members.filter(m => m.is_approved === 0);
      const approvedMembers = data.members.filter(m => m.is_approved === 1);

      // 1. Pending Alert Banner on Admin Dashboard
      const alertBanner = document.getElementById("pendingAlertBanner");
      if (pendingMembers.length > 0) {
        alertBanner.classList.remove("hidden");
        document.getElementById("pendingAlertBadge").innerText = \`\${pendingMembers.length} Pending\`;
        document.getElementById("pendingAlertList").innerHTML = pendingMembers.map(m => {
          const avatar = m.avatar_url
            ? \`<img src="\${m.avatar_url}" class="w-8 h-8 rounded-full object-cover shrink-0" />\`
            : \`<div class="w-8 h-8 rounded-full bg-amber-200 text-amber-950 font-black flex items-center justify-center text-xs shrink-0">\${(m.name || 'U')[0].toUpperCase()}</div>\`;
          return \`<div class="bg-white p-3 rounded-xl border border-amber-300 shadow-sm flex items-center justify-between gap-2">
            <div class="flex items-center gap-2.5 min-w-0">
              \${avatar}
              <div class="min-w-0">
                <p class="font-bold text-xs text-slate-900 truncate">\${m.name}</p>
                <p class="text-[11px] text-slate-500 font-mono truncate">\${m.email}</p>
              </div>
            </div>
            <div class="flex items-center gap-1 shrink-0">
              <button onclick="toggleMemberApproval(\${m.id}, true)" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-[11px] px-2.5 py-1 rounded-lg shadow-sm">
                Approve
              </button>
              <button onclick="deleteMember(\${m.id})" title="Reject Request" class="text-slate-400 hover:text-red-600 text-xs font-bold px-1.5 py-1">
                &times;
              </button>
            </div>
          </div>\`;
        }).join("");
      } else {
        alertBanner.classList.add("hidden");
      }

      // 2. Pending Members Card in Tab 4
      const pendingCard = document.getElementById("pendingMembersCard");
      if (pendingMembers.length > 0) {
        pendingCard.classList.remove("hidden");
        document.getElementById("pendingSectionCount").innerText = pendingMembers.length;
        document.getElementById("pendingMembersBody").innerHTML = pendingMembers.map(m => {
          const avatar = m.avatar_url
            ? \`<img src="\${m.avatar_url}" class="w-7 h-7 rounded-full object-cover shrink-0" />\`
            : \`<div class="w-7 h-7 rounded-full bg-amber-100 text-amber-900 font-bold flex items-center justify-center text-xs shrink-0">\${(m.name || 'U')[0].toUpperCase()}</div>\`;
          return \`<tr>
            <td class="px-4 py-2.5 font-semibold text-slate-900 flex items-center gap-2">
              \${avatar}
              <span>\${m.name}</span>
            </td>
            <td class="px-3 py-2.5 text-slate-700 font-mono text-xs">\${m.email}</td>
            <td class="px-3 py-2.5 text-center">
              <span class="bg-amber-100 text-amber-900 text-[10px] font-bold px-2 py-0.5 rounded-full">PENDING APPROVAL ⏳</span>
            </td>
            <td class="px-4 py-2.5 text-right space-x-2">
              <button onclick="toggleMemberApproval(\${m.id}, true)" class="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-3 py-1 rounded-lg shadow transition">
                Approve & Add to Pragati Ledger
              </button>
              <button onclick="deleteMember(\${m.id})" class="text-red-600 hover:underline text-xs font-semibold">
                Reject
              </button>
            </td>
          </tr>\`;
        }).join("");
      } else {
        pendingCard.classList.add("hidden");
      }

      // 3. Registered & Approved Club Members Table
      document.getElementById("membersBody").innerHTML = approvedMembers.length === 0
        ? \`<tr><td colspan="6" class="px-4 py-3 text-center text-slate-400">No approved members yet. Pre-add a member above.</td></tr>\`
        : approvedMembers.map(m => {
          const eq = (data.equityBreakdown || []).find(e => e.member_id === m.id);
          const totalSav = eq ? eq.ownSavings : (m.historical_savings || 0);
          const isGoogleLinked = Boolean(m.google_sub);
          const linkBadge = isGoogleLinked
            ? '<span class="bg-emerald-100 text-emerald-800 text-[10px] font-bold px-2 py-0.5 rounded-full">Google Linked ✅</span>'
            : '<span class="bg-slate-100 text-slate-600 text-[10px] font-medium px-2 py-0.5 rounded-full">Pre-Approved (Awaiting Sign-In)</span>';

          return \`<tr>
            <td class="px-4 py-3 font-semibold text-slate-900">\${m.name}</td>
            <td class="px-3 py-3 text-slate-600 font-mono text-xs">\${m.email}</td>
            <td class="px-3 py-3 text-right">₹\${(Number(m.historical_savings) || 0).toLocaleString("en-IN")}</td>
            <td class="px-3 py-3 text-right font-bold text-slate-800">₹\${(Number(totalSav) || 0).toLocaleString("en-IN")}</td>
            <td class="px-3 py-3 text-center">\${linkBadge}</td>
            <td class="px-4 py-3 text-right space-x-2">
              <button onclick="toggleMemberApproval(\${m.id}, false)" class="text-xs text-amber-700 hover:underline">Revoke</button>
              <button onclick="editMember(\${m.id})" class="text-indigo-600 text-xs font-bold hover:underline">Edit</button>
              <button onclick="openExitModal(\${m.id})" class="bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 px-2 py-0.5 rounded text-xs font-bold">Exit & Payout</button>
              <button onclick="deleteMember(\${m.id})" class="text-slate-400 hover:text-red-600 text-xs font-semibold ml-1">Delete</button>
            </td>
          </tr>\`;
        }).join("");

      // Active Loans Table
      document.getElementById("activeLoansCountBadge").innerText = \`\${data.loans.length} Active\`;
      document.getElementById("loansBody").innerHTML = data.loans.map(l => {
        const isEmi = l.loan_type === "EMI";
        const catBadge = isEmi ? "bg-blue-100 text-blue-800" : "bg-purple-100 text-purple-800";
        const monthlyInstallment = isEmi ? \`₹\${(Number(l.emi_amount) || 0).toLocaleString("en-IN")} / mo\` : \`Flex Interest\`;
        return \`<tr>
          <td class="px-4 py-3 font-semibold text-slate-900">\${l.member_name}</td>
          <td class="px-3 py-3"><span class="px-2 py-0.5 rounded text-xs font-bold \${catBadge}">\${isEmi ? "Term EMI" : "Flex"}</span></td>
          <td class="px-3 py-3 text-slate-500">\${l.start_date}</td>
          <td class="px-3 py-3 text-right">₹\${(Number(l.principal_amount) || 0).toLocaleString("en-IN")}</td>
          <td class="px-3 py-3 text-right font-black text-amber-700">₹\${(Number(l.outstanding_principal) || 0).toLocaleString("en-IN")}</td>
          <td class="px-3 py-3 text-right font-medium text-slate-700">\${monthlyInstallment}</td>
          <td class="px-3 py-3 text-right">\${l.interest_rate}%\${isEmi ? 'pa' : 'pm'}</td>
          <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
            <button onclick="openPrepayModal(\${l.id})" class="bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 px-2 py-1 rounded text-xs font-bold">Prepay</button>
            <button onclick="openForecloseModal(\${l.id})" class="bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 px-2 py-1 rounded text-xs font-bold">Foreclose</button>
            <button onclick="openEditLoanModal(\${l.id})" class="bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 px-2 py-1 rounded text-xs font-bold">Edit</button>
            <button onclick="deleteLoan(\${l.id})" class="bg-slate-50 hover:bg-red-50 text-slate-600 hover:text-red-700 border border-slate-200 hover:border-red-300 px-2 py-1 rounded text-xs font-bold">Delete</button>
          </td>
        </tr>\`;
      }).join("");

      // Equity Table
      document.getElementById("equityBody").innerHTML = data.equityBreakdown.map(e => \`<tr>
        <td class="px-4 py-3 font-semibold text-slate-900">\${e.name}</td>
        <td class="px-3 py-3 text-right">₹\${e.ownSavings.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right text-indigo-700 font-medium">+₹\${e.profitShare.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right font-bold text-slate-900">₹\${e.grossValue.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right text-red-600">\${e.activeLoanDeduction > 0 ? '-₹' + e.activeLoanDeduction.toLocaleString("en-IN") : '₹0'}</td>
        <td class="px-3 py-3 text-right text-red-600">\${e.pendingDuesDeduction > 0 ? '-₹' + e.pendingDuesDeduction.toLocaleString("en-IN") : '₹0'}</td>
        <td class="px-4 py-3 text-right font-black text-emerald-800 text-base">₹\${e.netPayout.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-center font-semibold text-slate-600">\${e.sharePct}%</td>
        <td class="px-3 py-3 text-right font-bold text-slate-700">₹\${e.maxLoanAllowed.toLocaleString("en-IN")}</td>
      </tr>\`).join("");

      // Exit History
      document.getElementById("exitCountBadge").innerText = \`\${data.exitedMembers.length} Exited\`;
      document.getElementById("exitHistoryBody").innerHTML = data.exitHistory.length === 0
        ? \`<tr><td colspan="9" class="px-4 py-3 text-center text-slate-400">No member withdrawals yet.</td></tr>\`
        : data.exitHistory.map(ex => \`<tr>
          <td class="px-4 py-2 font-medium">\${ex.exit_date}</td>
          <td class="px-3 py-2 font-semibold text-slate-900">\${ex.member_name}</td>
          <td class="px-3 py-2 text-right">₹\${ex.total_savings.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right text-emerald-700">+₹\${ex.profit_share.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right text-red-600">-₹\${ex.loan_deduction.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right text-red-600">-₹\${ex.dues_deduction.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right font-black text-emerald-800">₹\${ex.net_payout.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2">\${ex.payout_mode}</td>
          <td class="px-4 py-2 text-slate-500">\${ex.notes || '-'}</td>
        </tr>\`).join("");
      } catch (err) {
        console.error("renderAdminDashboard error:", err);
      }
    }

    // ------------------------------------------------------------------------
    // MULTI-MEMBER SELECTION & BULK COLLECTION
    // ------------------------------------------------------------------------
    function toggleSelectAllLedger(checked) {
      if (!STATE || !STATE.ledger) return;
      if (checked) {
        STATE.ledger.forEach(r => selectedLedgerIds.add(r.id));
      } else {
        selectedLedgerIds.clear();
      }
      document.querySelectorAll(".ledger-checkbox").forEach(cb => {
        cb.checked = checked;
        const tr = cb.closest("tr");
        if (tr) {
          if (checked) tr.classList.add("bg-emerald-50/50");
          else tr.classList.remove("bg-emerald-50/50");
        }
      });
      updateBulkActionBar();
    }

    function onLedgerCheckChange(id, checked) {
      if (checked) selectedLedgerIds.add(id);
      else selectedLedgerIds.delete(id);

      const selectAll = document.getElementById("selectAllLedger");
      if (selectAll && STATE && STATE.ledger) {
        selectAll.checked = selectedLedgerIds.size === STATE.ledger.length && STATE.ledger.length > 0;
      }
      updateBulkActionBar();
    }

    function clearLedgerSelection() {
      selectedLedgerIds.clear();
      const selectAll = document.getElementById("selectAllLedger");
      if (selectAll) selectAll.checked = false;
      document.querySelectorAll(".ledger-checkbox").forEach(cb => {
        cb.checked = false;
        const tr = cb.closest("tr");
        if (tr) tr.classList.remove("bg-emerald-50/50");
      });
      updateBulkActionBar();
    }

    function updateBulkActionBar() {
      const bar = document.getElementById("bulkActionBar");
      const count = selectedLedgerIds.size;
      document.getElementById("bulkSelectedCount").innerText = count;

      if (count > 0 && STATE && STATE.ledger) {
        let totalDues = 0;
        STATE.ledger.forEach(r => {
          if (selectedLedgerIds.has(r.id)) {
            const due = r.saving_due + r.loan_principal_due + r.loan_interest_due + r.late_penalty_due + r.absence_fine_due;
            const paid = r.saving_paid + r.loan_principal_paid + r.loan_interest_paid + r.late_penalty_paid + r.absence_fine_paid;
            totalDues += Math.max(0, due - paid);
          }
        });
        document.getElementById("bulkSelectedTotalDue").innerText = "₹" + totalDues.toLocaleString("en-IN");
        bar.classList.remove("hidden");
      } else {
        bar.classList.add("hidden");
      }
    }

    let bulkAttendanceMap = {};

    function openBulkCollectModal() {
      if (selectedLedgerIds.size === 0) return alert("Please select at least one member.");
      const selectedRows = STATE.ledger.filter(r => selectedLedgerIds.has(r.id));

      document.getElementById("bulkModalSubtitle").innerText =
        \`Collecting dues for \${selectedRows.length} selected members for cycle \${STATE.cycle}\`;

      bulkAttendanceMap = {};
      let allAttended = true;
      selectedRows.forEach(r => {
        bulkAttendanceMap[r.id] = r.attended === 1;
        if (r.attended !== 1) allAttended = false;
      });
      document.getElementById("bulkAttendedAll").checked = allAttended;
      document.getElementById("bulkCollectionDate").value = todayStr;

      recalculateBulkModalValues();

      document.getElementById("bulkCollectModal").classList.remove("hidden");
      document.getElementById("bulkCollectModal").classList.add("flex");
    }

    function closeBulkCollectModal() {
      document.getElementById("bulkCollectModal").classList.add("hidden");
      document.getElementById("bulkCollectModal").classList.remove("flex");
    }

    function onBulkAttendedAllToggle(checked) {
      const selectedRows = STATE.ledger.filter(r => selectedLedgerIds.has(r.id));
      selectedRows.forEach(r => { bulkAttendanceMap[r.id] = checked; });
      recalculateBulkModalValues();
    }

    function onBulkRowAttendedChange(ledgerId, checked) {
      bulkAttendanceMap[ledgerId] = checked;
      const selectedRows = STATE.ledger.filter(r => selectedLedgerIds.has(r.id));
      document.getElementById("bulkAttendedAll").checked = selectedRows.every(r => bulkAttendanceMap[r.id] !== false);
      recalculateBulkModalValues();
    }

    function recalculateBulkModalValues() {
      if (!STATE || !STATE.ledger) return;
      const selectedRows = STATE.ledger.filter(r => selectedLedgerIds.has(r.id));
      const activeAbsFine = (STATE.activeRulesForCycle && STATE.activeRulesForCycle.ABSENCE_FINE !== undefined)
        ? Number(STATE.activeRulesForCycle.ABSENCE_FINE)
        : 100;

      let totalSav = 0;
      let totalPrin = 0;
      let totalInt = 0;
      let totalFines = 0;
      let grandTotal = 0;

      document.getElementById("bulkModalBody").innerHTML = selectedRows.map(r => {
        const isPresent = bulkAttendanceMap[r.id] !== undefined ? bulkAttendanceMap[r.id] : (r.attended === 1);
        const sav = r.saving_due;
        const prin = r.loan_principal_due;
        const intAmt = r.loan_interest_due;
        const absFine = isPresent ? 0 : activeAbsFine;
        const lateFine = Number(r.late_penalty_due || 0);
        const fines = absFine + lateFine;
        const total = sav + prin + intAmt + fines;

        totalSav += sav;
        totalPrin += prin;
        totalInt += intAmt;
        totalFines += fines;
        grandTotal += total;

        return \`<tr>
          <td class="px-3 py-2 font-medium text-slate-900">\${r.member_name}</td>
          <td class="px-2 py-2 text-center">
            <input type="checkbox" \${isPresent ? 'checked' : ''} onchange="onBulkRowAttendedChange(\${r.id}, this.checked)" class="w-4 h-4 accent-emerald-600 rounded cursor-pointer" title="Uncheck if absent (adds ₹\${activeAbsFine} fine)" />
          </td>
          <td class="px-2 py-2 text-right">₹\${sav.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 text-right">₹\${prin.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 text-right">₹\${intAmt.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 text-right \${fines > 0 ? 'text-red-700 font-semibold' : 'text-slate-400'}">₹\${fines.toLocaleString("en-IN")}</td>
          <td class="px-3 py-2 text-right font-bold text-emerald-800">₹\${total.toLocaleString("en-IN")}</td>
        </tr>\`;
      }).join("");

      document.getElementById("bulkSummaryCount").innerText = selectedRows.length;
      document.getElementById("bulkSummarySav").innerText = "₹" + totalSav.toLocaleString("en-IN");
      document.getElementById("bulkSummaryLoans").innerText = "₹" + (totalPrin + totalInt + totalFines).toLocaleString("en-IN");
      document.getElementById("bulkSummaryGrand").innerText = "₹" + grandTotal.toLocaleString("en-IN");
      document.getElementById("bulkModalBtnAmt").innerText = "₹" + grandTotal.toLocaleString("en-IN");
    }

    async function submitBulkCollection() {
      const selectedRows = STATE.ledger.filter(r => selectedLedgerIds.has(r.id));
      if (selectedRows.length === 0) return alert("No members selected.");

      const payDate = document.getElementById("bulkCollectionDate").value || todayStr;
      const activeAbsFine = (STATE.activeRulesForCycle && STATE.activeRulesForCycle.ABSENCE_FINE !== undefined)
        ? Number(STATE.activeRulesForCycle.ABSENCE_FINE)
        : 100;

      const items = selectedRows.map(r => {
        const isPresent = bulkAttendanceMap[r.id] !== undefined ? bulkAttendanceMap[r.id] : (r.attended === 1);
        return {
          id: r.id,
          attended: isPresent,
          saving_paid: r.saving_due,
          loan_principal_paid: r.loan_principal_due,
          loan_interest_paid: r.loan_interest_due,
          late_penalty_paid: r.late_penalty_due,
          absence_fine_paid: isPresent ? 0 : activeAbsFine,
        };
      });

      const res = await api("/api/ledger/bulk-collect", "POST", { items, payment_date: payDate });
      if (res.error) return alert(res.error);

      closeBulkCollectModal();
      clearLedgerSelection();
      alert(\`Bulk Collection Complete! \${res.count} members collected (Total: ₹\${res.total_collected.toLocaleString("en-IN")})\`);
      loadApp();
    }

    // ------------------------------------------------------------------------
    // MEMBER APPROVALS, SETTINGS & CRUD
    // ------------------------------------------------------------------------
    async function toggleMemberApproval(memberId, approve) {
      const res = await api("/api/members/approve", "POST", { member_id: memberId, is_approved: approve ? 1 : 0 });
      if (res.error) return alert(res.error);
      loadApp();
    }

    async function deleteMember(memberId) {
      if (!confirm("Are you sure you want to delete / reject this member or access request?")) return;
      const res = await api("/api/members/delete", "POST", { member_id: memberId });
      if (res.error) return alert(res.error);
      loadApp();
    }

    function toggleNavDropdown(id) {
      document.querySelectorAll(".nav-dropdown").forEach(el => {
        if (el.id !== id) el.classList.add("hidden");
      });
      const target = document.getElementById(id);
      if (target) target.classList.toggle("hidden");
    }

    document.addEventListener("click", (e) => {
      const nav = document.getElementById("adminNavInner");
      if (nav && !nav.contains(e.target)) {
        document.querySelectorAll(".nav-dropdown").forEach(el => el.classList.add("hidden"));
      }
    });

    function switchTab(tab) {
      document.querySelectorAll(".nav-dropdown").forEach(el => el.classList.add("hidden"));
      document.querySelectorAll(".tab-view").forEach(el => el.classList.add("hidden"));
      document.querySelectorAll(".tab-btn").forEach(el => {
        el.classList.remove("border-white", "text-white");
        el.classList.add("border-transparent", "text-emerald-200");
      });
      const viewEl = document.getElementById("view-" + tab);
      if (viewEl) viewEl.classList.remove("hidden");

      const groupMap = {
        equity: "tab-group-accounts",
        settlement: "tab-group-accounts",
        import: "tab-group-accounts",
        settings: "tab-group-admin",
        simulate: "tab-group-admin",
        audit: "tab-group-admin",
      };
      const btnId = groupMap[tab] || ("tab-" + tab);
      const btn = document.getElementById(btnId);
      if (btn) {
        btn.classList.add("border-white", "text-white");
        btn.classList.remove("border-transparent", "text-emerald-200");
      }
      if (tab === "settlement") loadSettlement();
      if (tab === "audit") loadAuditLogs();
    }

    function resolveRateFromState(ruleType, dateStr) {
      if (!STATE || !STATE.rateSchedules) return 0;
      const matches = STATE.rateSchedules
        .filter(r => r.rule_type === ruleType && r.effective_from <= dateStr && (!r.effective_to || r.effective_to >= dateStr))
        .sort((a, b) => b.effective_from.localeCompare(a.effective_from));
      return matches.length ? matches[0].rate_value : 0;
    }

    function onSelectedLoanMemberChange() {
      const memId = Number(document.getElementById("loanMember").value);
      if (!STATE || !STATE.equityBreakdown) return;
      const eq = STATE.equityBreakdown.find(e => e.member_id === memId);
      const badge = document.getElementById("memberLoanQuotaBadge");
      if (eq) {
        const mult = STATE.settings.max_loan_savings_pct || 200;
        badge.innerHTML = \`Savings: <b>₹\${eq.ownSavings.toLocaleString("en-IN")}</b> • Max \${mult}% Loan Cap: <b class="text-emerald-700">₹\${eq.maxLoanAllowed.toLocaleString("en-IN")}</b>\`;
      }
    }

    function validateLoanAmountInput() {
      const memId = Number(document.getElementById("loanMember").value);
      const amt = Number(document.getElementById("loanAmount").value);
      if (!STATE || !STATE.equityBreakdown) return;
      const eq = STATE.equityBreakdown.find(e => e.member_id === memId);
      if (eq && amt > eq.maxLoanAllowed) {
        document.getElementById("loanAmount").classList.add("border-red-500", "text-red-700");
      } else {
        document.getElementById("loanAmount").classList.remove("border-red-500", "text-red-700");
      }
    }

    function onLoanTypeChange() {
      const type = document.getElementById("loanType").value;
      const dt = document.getElementById("loanStartDate").value || todayStr;
      const ruleType = type === "EMI" ? "EMI_RATE_PA" : "FLEX_RATE_PM";
      document.getElementById("loanRate").value = resolveRateFromState(ruleType, dt);
      const unitEl = document.getElementById("loanRateUnit");
      if (unitEl) unitEl.innerText = type === "EMI" ? "% p.a." : "% p.m.";
      document.getElementById("tenureContainer").style.display = type === "EMI" ? "block" : "none";
    }

    function onLoanDateChange() {
      onLoanTypeChange();
    }

    async function issueLoan() {
      const memId = Number(document.getElementById("loanMember").value);
      const amt = Number(document.getElementById("loanAmount").value);
      const type = document.getElementById("loanType").value;

      if (!amt || amt <= 0) return alert("Please enter a valid loan amount.");

      const res = await api("/api/loans", "POST", {
        member_id: memId,
        loan_type: type,
        principal_amount: amt,
        start_date: document.getElementById("loanStartDate").value,
        interest_rate: Number(document.getElementById("loanRate").value),
        tenure_months: Number(document.getElementById("loanTenure").value),
        use_dynamic_rate: document.getElementById("loanDynamicRate").checked,
      });

      if (res.error) return alert(res.error);
      alert(\`Loan Disbursed Successfully! Category: \${type}, Rate: \${res.applied_rate}%\`);
      document.getElementById("loanAmount").value = "";
      loadApp();
    }

    function editRateRule(rt) {
      if (typeof rt === "number") rt = (STATE && STATE.rateSchedules ? STATE.rateSchedules : []).find(x => x.id === rt);
      if (!rt) return;
      document.getElementById("editRateId").value = rt.id;
      document.getElementById("rateRuleType").value = rt.rule_type;
      document.getElementById("rateValue").value = rt.rate_value;
      document.getElementById("rateFrom").value = rt.effective_from;
      document.getElementById("rateTo").value = rt.effective_to || "";
      document.getElementById("rateNotes").value = rt.notes || "";
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function resetRateForm() {
      document.getElementById("editRateId").value = "";
      document.getElementById("rateValue").value = "";
      document.getElementById("rateFrom").value = "";
      document.getElementById("rateTo").value = "";
      document.getElementById("rateNotes").value = "";
    }

    async function saveRateRule() {
      const applyExisting = document.querySelector('input[name="rateTargetRadio"]:checked')?.value === "EXISTING_TOO";
      const res = await api("/api/rates", "POST", {
        id: document.getElementById("editRateId").value || null,
        rule_type: document.getElementById("rateRuleType").value,
        rate_value: document.getElementById("rateValue").value,
        effective_from: document.getElementById("rateFrom").value,
        effective_to: document.getElementById("rateTo").value,
        notes: document.getElementById("rateNotes").value,
        apply_to_existing_loans: applyExisting,
      });
      if (res.error) return alert(res.error);
      resetRateForm();
      alert("Rate / Penalty Rule Saved Successfully!");
      loadApp();
    }

    async function deleteRateRule(id) {
      if (!confirm("Are you sure you want to delete this rate/penalty schedule rule?")) return;
      await api("/api/rates/delete", "POST", { id });
      loadApp();
    }

    async function recalculateCycle() {
      const cycle = document.getElementById("cyclePicker").value;
      if (!confirm(\`Recalculate pending collection demands for \${cycle} based on active effective-dated rates?\`)) return;
      await api("/api/ledger/recalculate", "POST", { cycle });
      loadApp();
    }

    function openPrepayModal(loan) {
      if (typeof loan === "number") loan = (STATE && STATE.loans ? STATE.loans : []).find(x => x.id === loan);
      if (!loan) return;
      document.getElementById("prepayLoanId").value = loan.id;
      document.getElementById("prepaySubtitle").innerText = \`Member: \${loan.member_name} • \${loan.loan_type === 'EMI' ? 'Term EMI' : 'Flex Loan'}\`;
      document.getElementById("prepayCurrentOut").innerText = "₹" + (Number(loan.outstanding_principal) || 0).toLocaleString("en-IN");
      document.getElementById("prepayAmount").value = "";
      document.getElementById("prepayAdjustmentContainer").style.display = loan.loan_type === "EMI" ? "block" : "none";
      document.getElementById("prepayModal").classList.remove("hidden");
      document.getElementById("prepayModal").classList.add("flex");
    }

    function closePrepayModal() {
      document.getElementById("prepayModal").classList.add("hidden");
      document.getElementById("prepayModal").classList.remove("flex");
    }

    async function submitPrepayment() {
      const loanId = Number(document.getElementById("prepayLoanId").value);
      const amt = Number(document.getElementById("prepayAmount").value);
      if (!amt || amt <= 0) return alert("Please enter a valid prepayment amount.");

      const res = await api("/api/loans/prepay", "POST", {
        loan_id: loanId,
        payment_amount: amt,
        payment_date: document.getElementById("prepayDate").value,
        emi_adjustment_mode: document.getElementById("prepayEmiMode").value,
        notes: document.getElementById("prepayNotes").value,
      });

      if (res.error) return alert(res.error);
      closePrepayModal();
      alert(\`Partial Prepayment of ₹\${amt.toLocaleString("en-IN")} recorded! Remaining Outstanding: ₹\${res.new_outstanding.toLocaleString("en-IN")}\`);
      loadApp();
    }

    function openForecloseModal(loan) {
      if (typeof loan === "number") loan = (STATE && STATE.loans ? STATE.loans : []).find(x => x.id === loan);
      if (!loan) return;
      document.getElementById("forecloseLoanId").value = loan.id;
      document.getElementById("forecloseSubtitle").innerText = \`Member: \${loan.member_name} • Sanctioned: ₹\${(Number(loan.principal_amount) || 0).toLocaleString("en-IN")}\`;
      
      const fDate = document.getElementById("forecloseDate").value || todayStr;
      const feePct = resolveRateFromState("FORECLOSURE_PENALTY", fDate) || 0;
      const rate = loan.interest_rate;
      const monthlyRate = loan.loan_type === "EMI" ? (rate / 12 / 100) : (rate / 100);
      const outPrin = Number(loan.outstanding_principal) || 0;
      const accruedInt = Math.round(outPrin * monthlyRate);
      const fee = Math.round(outPrin * (feePct / 100));
      const total = outPrin + accruedInt + fee;

      document.getElementById("fcPrin").innerText = "₹" + outPrin.toLocaleString("en-IN");
      document.getElementById("fcInt").innerText = "₹" + accruedInt.toLocaleString("en-IN");
      document.getElementById("fcPenPct").innerText = feePct;
      document.getElementById("fcFee").innerText = "₹" + fee.toLocaleString("en-IN");
      document.getElementById("fcTotal").innerText = "₹" + total.toLocaleString("en-IN");

      document.getElementById("forecloseModal").classList.remove("hidden");
      document.getElementById("forecloseModal").classList.add("flex");
    }

    function closeForecloseModal() {
      document.getElementById("forecloseModal").classList.add("hidden");
      document.getElementById("forecloseModal").classList.remove("flex");
    }

    async function submitForeclosure() {
      const loanId = Number(document.getElementById("forecloseLoanId").value);
      const res = await api("/api/loans/foreclose", "POST", {
        loan_id: loanId,
        foreclosure_date: document.getElementById("forecloseDate").value,
        notes: document.getElementById("forecloseNotes").value,
      });
      if (res.error) return alert(res.error);
      closeForecloseModal();
      alert(\`Loan Foreclosed! Total Settled: ₹\${res.total_collected.toLocaleString("en-IN")}\`);
      loadApp();
    }

    function openEditLoanModal(loan) {
      if (typeof loan === "number") loan = (STATE && STATE.loans ? STATE.loans : []).find(x => x.id === loan);
      if (!loan) return alert("Loan not found");

      document.getElementById("editLoanId").value = loan.id;
      document.getElementById("editLoanMemberName").innerText = loan.member_name;
      document.getElementById("editLoanTypeBadge").innerText = loan.loan_type === "EMI" ? "Term EMI" : "Monthly Flex";
      document.getElementById("editLoanPrincipal").value = loan.principal_amount;
      document.getElementById("editLoanOutstanding").value = loan.outstanding_principal;
      document.getElementById("editLoanRate").value = loan.interest_rate;
      document.getElementById("editLoanTenure").value = loan.tenure_months;
      document.getElementById("editLoanStartDate").value = loan.start_date;
      document.getElementById("editLoanStatus").value = loan.status;
      document.getElementById("editLoanDynamic").checked = Boolean(loan.use_dynamic_rate);
      document.getElementById("editLoanNotes").value = "";

      document.getElementById("editLoanModal").classList.remove("hidden");
      document.getElementById("editLoanModal").classList.add("flex");
    }

    function closeEditLoanModal() {
      document.getElementById("editLoanModal").classList.add("hidden");
      document.getElementById("editLoanModal").classList.remove("flex");
    }

    async function submitEditLoan() {
      const loanId = Number(document.getElementById("editLoanId").value);
      const prin = Number(document.getElementById("editLoanPrincipal").value);
      const out = Number(document.getElementById("editLoanOutstanding").value);
      const rate = Number(document.getElementById("editLoanRate").value);
      const tenure = Number(document.getElementById("editLoanTenure").value);
      const sDate = document.getElementById("editLoanStartDate").value;
      const stat = document.getElementById("editLoanStatus").value;
      const dyn = document.getElementById("editLoanDynamic").checked;
      const notes = document.getElementById("editLoanNotes").value;

      if (isNaN(prin) || prin <= 0) return alert("Please enter a valid principal amount.");
      if (isNaN(out) || out < 0) return alert("Outstanding principal cannot be negative.");
      if (isNaN(rate) || rate < 0) return alert("Please enter a valid interest rate.");

      const res = await api("/api/loans/update", "POST", {
        loan_id: loanId,
        principal_amount: prin,
        outstanding_principal: out,
        interest_rate: rate,
        tenure_months: tenure,
        start_date: sDate,
        status: stat,
        use_dynamic_rate: dyn,
        notes: notes || "Admin modified loan details via Edit Loan Modal",
      });

      if (res.error) return alert(res.error);
      closeEditLoanModal();
      alert("Loan updated successfully! Monthly demands recalculated and activity logged to Audit Trail.");
      loadApp();
    }

    async function deleteLoan(loanId) {
      if (typeof loanId === "object" && loanId.id) loanId = loanId.id;
      const loan = (STATE && STATE.loans ? STATE.loans : []).find(x => x.id === loanId);
      const memName = loan ? loan.member_name : "this member";
      const reason = prompt(\`Are you sure you want to completely cancel/delete this loan for \${memName}?\nThis action removes loan repayment records and recalculates monthly demands.\n\nEnter deletion reason for the Audit Trail:\`);
      if (reason === null) return;
      if (!reason.trim()) return alert("A reason is mandatory for deleting a loan.");

      const res = await api("/api/loans/delete", "POST", {
        loan_id: loanId,
        reason: reason.trim()
      });

      if (res.error) return alert(res.error);
      alert("Loan deleted successfully and recorded in Audit Trail.");
      loadApp();
    }

    async function loadAuditLogs() {
      const entity = document.getElementById("auditFilterEntity") ? document.getElementById("auditFilterEntity").value : "ALL";
      const res = await api(\`/api/audit-logs?entity=\${entity}&limit=100\`);
      if (res.error) return alert(res.error);
      const tbody = document.getElementById("auditLogsBody");
      if (!res.logs || res.logs.length === 0) {
        tbody.innerHTML = \`<tr><td colspan="5" class="px-4 py-4 text-center text-slate-400">No audit activity logged yet.</td></tr>\`;
        return;
      }
      tbody.innerHTML = res.logs.map(log => {
        let detailsHtml = "";
        try {
          const parsed = JSON.parse(log.details);
          detailsHtml = \`<pre class="text-[11px] bg-slate-50 p-1.5 rounded border border-slate-200 overflow-x-auto whitespace-pre-wrap max-w-xl font-mono">\${JSON.stringify(parsed, null, 2)}</pre>\`;
        } catch (_) {
          detailsHtml = \`<span class="text-xs text-slate-600">\${log.details}</span>\`;
        }
        const actionBadge = log.action.includes("DELETED") ? "bg-red-100 text-red-800"
          : log.action.includes("FORECLOSED") ? "bg-purple-100 text-purple-800"
          : log.action.includes("UPDATED") ? "bg-blue-100 text-blue-800"
          : log.action.includes("DISBURSED") ? "bg-emerald-100 text-emerald-800"
          : "bg-slate-100 text-slate-700";

        const dt = new Date(log.timestamp);
        const dateFormatted = !isNaN(dt.getTime()) ? dt.toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "short", timeStyle: "medium" }) : log.timestamp;

        return \`<tr>
          <td class="px-3 py-2.5 whitespace-nowrap text-slate-600 font-sans text-xs">
            <div class="font-bold text-slate-800">\${dateFormatted}</div>
            <div class="text-[10px] text-slate-400 font-mono">\${log.timestamp}</div>
          </td>
          <td class="px-3 py-2.5">
            <div class="font-bold text-slate-900">\${log.email}</div>
            <div class="text-[10px] text-slate-500 font-sans">User ID: \${log.user_id !== null ? log.user_id : '0'} (\${log.role})</div>
          </td>
          <td class="px-3 py-2.5 whitespace-nowrap">
            <span class="px-2 py-0.5 rounded text-[11px] font-bold \${actionBadge}">\${log.action}</span>
          </td>
          <td class="px-3 py-2.5 whitespace-nowrap">
            <span class="font-bold text-slate-700">\${log.entity}</span>
            \${log.entity_id ? \`<span class="text-slate-400 font-normal">#\${log.entity_id}</span>\` : ''}
          </td>
          <td class="px-4 py-2.5">\${detailsHtml}</td>
        </tr>\`;
      }).join("");
    }

    async function openExitModal(memberId) {
      const preview = await api(\`/api/members/exit/preview?member_id=\${memberId}\`);
      if (preview.error) return alert(preview.error);

      document.getElementById("exitMemberId").value = memberId;
      document.getElementById("exitSubtitle").innerText = \`Member: \${preview.member.name} (\${preview.member.email})\`;
      
      const eq = preview.equity;
      document.getElementById("exitOwnSav").innerText = "₹" + eq.ownSavings.toLocaleString("en-IN");
      document.getElementById("exitProfit").innerText = "+₹" + eq.profitShare.toLocaleString("en-IN");
      document.getElementById("exitLoanDed").innerText = "-₹" + eq.activeLoanDeduction.toLocaleString("en-IN");
      document.getElementById("exitDuesDed").innerText = "-₹" + eq.pendingDuesDeduction.toLocaleString("en-IN");
      document.getElementById("exitNetPayout").innerText = "₹" + eq.netPayout.toLocaleString("en-IN");

      const warn = document.getElementById("exitCashWarning");
      if (!preview.canPayout && eq.netPayout > 0) {
        warn.classList.remove("hidden");
        document.getElementById("btnConfirmExit").disabled = true;
      } else {
        warn.classList.add("hidden");
        document.getElementById("btnConfirmExit").disabled = false;
      }

      document.getElementById("exitModal").classList.remove("hidden");
      document.getElementById("exitModal").classList.add("flex");
    }

    function closeExitModal() {
      document.getElementById("exitModal").classList.add("hidden");
      document.getElementById("exitModal").classList.remove("flex");
    }

    async function submitExitSettlement() {
      const memberId = Number(document.getElementById("exitMemberId").value);
      if (!confirm("Are you sure you want to finalize this member's withdrawal? This will close their loans and record the net payout.")) return;

      const res = await api("/api/members/exit", "POST", {
        member_id: memberId,
        exit_date: document.getElementById("exitDate").value,
        payout_mode: document.getElementById("exitMode").value,
        notes: document.getElementById("exitNotes").value,
      });

      if (res.error) return alert(res.error);
      closeExitModal();
      alert(\`Member Exit Completed! Net Payout: ₹\${res.net_payout.toLocaleString("en-IN")} recorded.\`);
      loadApp();
    }

    async function markAttendance(ledgerId, attended) {
      const res = await api("/api/ledger/attendance", "POST", { id: ledgerId, attended: Boolean(attended) });
      if (res.error) return alert(res.error);
      loadApp();
    }

    let CURRENT_PAY_ROW = null;

    function onPayAttendedChange() {
      if (!CURRENT_PAY_ROW) return;
      const attended = document.getElementById("payAttended").checked;
      const absFineRate = (STATE.activeRulesForCycle && STATE.activeRulesForCycle.ABSENCE_FINE !== undefined)
        ? Number(STATE.activeRulesForCycle.ABSENCE_FINE)
        : 100;
      const newDueFine = attended ? 0 : absFineRate;
      document.getElementById("dueFine").innerText = newDueFine;
      document.getElementById("paidFine").value = attended ? 0 : (CURRENT_PAY_ROW.absence_fine_paid || newDueFine);
    }

    function onApplyLatePenChange() {
      if (!CURRENT_PAY_ROW) return;
      const apply = document.getElementById("applyLatePen").checked;
      const basePenDue = Number(CURRENT_PAY_ROW.late_penalty_due || 0);
      let extraPen = 0;

      if (apply && !CURRENT_PAY_ROW.interest_late_applied) {
        const savPct = Number(STATE.activeRulesForCycle?.LATE_SAVINGS_PENALTY ?? 10);
        const loanPct = Number(STATE.activeRulesForCycle?.LATE_INT_PENALTY ?? 5);
        const unpaidSav = Math.max(0, Number(CURRENT_PAY_ROW.saving_due || 0) - Number(document.getElementById("paidSav").value || 0));
        const unpaidPrin = Math.max(0, Number(CURRENT_PAY_ROW.loan_principal_due || 0) - Number(document.getElementById("paidPrin").value || 0));
        const unpaidInt = Math.max(0, Number(CURRENT_PAY_ROW.loan_interest_due || 0) - Number(document.getElementById("paidInt").value || 0));
        extraPen = Math.round(unpaidSav * (savPct / 100)) + Math.round((unpaidPrin + unpaidInt) * (loanPct / 100));
      }

      const newDuePen = basePenDue + extraPen;
      document.getElementById("duePen").innerText = newDuePen;
      if (apply || CURRENT_PAY_ROW.late_penalty_paid === 0) {
        document.getElementById("paidPen").value = newDuePen;
      }
    }

    function openPayModal(r) {
      if (typeof r === "number") r = (STATE && STATE.ledger ? STATE.ledger : []).find(x => x.id === r);
      if (!r) return;
      CURRENT_PAY_ROW = r;
      const absFineRate = (STATE.activeRulesForCycle && STATE.activeRulesForCycle.ABSENCE_FINE !== undefined)
        ? Number(STATE.activeRulesForCycle.ABSENCE_FINE)
        : 100;

      document.getElementById("payModalTitle").innerText = \`Collect: \${r.member_name} (\${r.cycle_month})\`;
      document.getElementById("payLedgerId").value = r.id;
      document.getElementById("payAttended").checked = r.attended === 1;
      document.getElementById("modalAbsFineRate").innerText = absFineRate;

      const box = document.getElementById("pendingFineBreakdownBox");
      const listEl = document.getElementById("pendingFineBreakdownList");
      if (r.pending_fine_info && r.pending_fine_info.pendingMonthsCount > 0) {
        box.classList.remove("hidden");
        document.getElementById("pendingFineTotalLabel").innerText = "₹" + r.pending_fine_info.totalFine.toLocaleString("en-IN");
        listEl.innerHTML = r.pending_fine_info.breakdown.map(b => {
          const parts = [];
          if (b.saving_pending > 0) parts.push(\`Sav: ₹\${b.saving_pending}×\${b.savings_pct}%×\${b.months_overdue}mo=₹\${b.savings_fine}\`);
          if (b.principal_pending > 0 || b.interest_pending > 0) {
            parts.push(\`EMI/Loan: ₹\${b.principal_pending + b.interest_pending}×\${b.loan_pct}%=₹\${b.loan_fine}\`);
          }
          return \`<div class="flex justify-between gap-2"><span>\${b.cycle_month} (\${parts.join(', ')})</span><span class="font-bold shrink-0">₹\${b.fine}</span></div>\`;
        }).join("");
      } else {
        box.classList.add("hidden");
        listEl.innerHTML = "";
      }

      document.getElementById("dueSav").innerText = r.saving_due;
      document.getElementById("paidSav").value = r.saving_paid || r.saving_due;
      document.getElementById("duePrin").innerText = r.loan_principal_due;
      document.getElementById("paidPrin").value = r.loan_principal_paid || r.loan_principal_due;
      document.getElementById("dueInt").innerText = r.loan_interest_due;
      document.getElementById("paidInt").value = r.loan_interest_paid || r.loan_interest_due;
      document.getElementById("duePen").innerText = r.late_penalty_due;
      document.getElementById("paidPen").value = r.late_penalty_paid || r.late_penalty_due;
      document.getElementById("dueFine").innerText = r.absence_fine_due;
      document.getElementById("paidFine").value = r.absence_fine_paid || r.absence_fine_due;
      document.getElementById("modalSavingsPenPct").innerText = STATE.activeRulesForCycle.LATE_SAVINGS_PENALTY ?? 10;
      document.getElementById("modalPenaltyPct").innerText = STATE.activeRulesForCycle.LATE_INT_PENALTY ?? 5;
      document.getElementById("applyLatePen").checked = false;
      document.getElementById("payModal").classList.remove("hidden");
      document.getElementById("payModal").classList.add("flex");
    }

    function closePayModal() {
      document.getElementById("payModal").classList.add("hidden");
      document.getElementById("payModal").classList.remove("flex");
    }

    async function submitPayment() {
      await api("/api/ledger/update", "POST", {
        id: document.getElementById("payLedgerId").value,
        attended: document.getElementById("payAttended").checked,
        saving_paid: document.getElementById("paidSav").value,
        loan_principal_paid: document.getElementById("paidPrin").value,
        loan_interest_paid: document.getElementById("paidInt").value,
        late_penalty_paid: document.getElementById("paidPen").value,
        absence_fine_paid: document.getElementById("paidFine").value,
        apply_late_penalty: document.getElementById("applyLatePen").checked,
      });
      closePayModal();
      loadApp();
    }

    function editMember(m) {
      if (typeof m === "number") m = (STATE && STATE.members ? STATE.members : []).find(x => x.id === m);
      if (!m) return;
      document.getElementById("editMemberId").value = m.id;
      document.getElementById("memName").value = m.name;
      document.getElementById("memEmail").value = m.email;
      document.getElementById("memPhone").value = m.phone || "";
      document.getElementById("memHist").value = Number(m.historical_savings) || 0;
      document.getElementById("memFormTitle").innerText = \`Update: \${m.name}\`;
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function resetMemberForm() {
      document.getElementById("editMemberId").value = "";
      document.getElementById("memName").value = "";
      document.getElementById("memEmail").value = "";
      document.getElementById("memPhone").value = "";
      document.getElementById("memHist").value = "";
      document.getElementById("memFormTitle").innerText = "Add / Update Member";
    }

    async function saveMember() {
      const name = document.getElementById("memName").value.trim();
      const email = document.getElementById("memEmail").value.trim();
      if (!name || !email) return alert("Member full name and Google account email are required.");

      const res = await api("/api/members", "POST", {
        id: document.getElementById("editMemberId").value || null,
        name,
        email,
        phone: document.getElementById("memPhone").value.trim(),
        historical_savings: Number(document.getElementById("memHist").value || 0),
        is_approved: 1,
      });
      if (res.error) return alert(res.error);
      resetMemberForm();
      alert('Member "' + name + '" (' + email + ') saved and pre-approved successfully! When this member signs in with their Google account, they will get instant access.');
      loadApp();
    }

    async function seed12Members() {
      if (!confirm("Quick seed 12 group members with default monthly savings of ₹1,000?")) return;
      const res = await api("/api/members/seed-12", "POST", {});
      if (res.error) return alert(res.error);
      alert("12 Group Members Initialized Successfully!");
      loadApp();
    }

    async function loadSettlement() {
      const mode = document.getElementById("settlementMode").value;
      const data = await api(\`/api/settlement?mode=\${mode}\`);
      document.getElementById("settlementBody").innerHTML = data.payouts.map(p => \`<tr>
        <td class="px-4 py-3 font-semibold text-slate-900">\${p.name}</td>
        <td class="px-3 py-3 text-right">₹\${p.ownSavings.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right text-emerald-700 font-medium">+₹\${p.profitShare.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right text-red-600">-₹\${p.activeLoanDeduction.toLocaleString("en-IN")}</td>
        <td class="px-3 py-3 text-right text-red-600">-₹\${p.pendingDuesDeduction.toLocaleString("en-IN")}</td>
        <td class="px-4 py-3 text-right font-black text-slate-900 text-base">₹\${p.netPayout.toLocaleString("en-IN")}</td>
      </tr>\`).join("");
    }

    async function saveSettings() {
      await api("/api/settings", "POST", {
        group_name: document.getElementById("cfgName").value,
        monthly_saving_amount: Number(document.getElementById("cfgSaving").value),
        max_loan_savings_pct: Number(document.getElementById("cfgMaxSavingsPct").value),
        exit_profit_share_mode: document.getElementById("cfgExitMode").value,
        google_client_id: document.getElementById("cfgGoogleClientId").value,
        admin_email: document.getElementById("cfgAdminEmail").value,
        emi_loan_max: Number(document.getElementById("cfgEmiMax").value),
        flex_loan_max: Number(document.getElementById("cfgFlexMax").value),
        opening_corpus_adjustment: Number(document.getElementById("cfgAdj").value),
        admin_pin: document.getElementById("cfgPin").value,
        ledger_start_month: document.getElementById("cfgLedgerStartMonth")?.value || "2027-01",
        razorpay_key_id: document.getElementById("cfgRazorpayKeyId")?.value.trim() || "",
      });
      const newCid = document.getElementById("cfgGoogleClientId").value.trim();
      if (newCid) window.APP_CONFIG.google_client_id = newCid;
      initGoogleAuth();
      alert("Group Settings Successfully Updated!");
      loadApp();
    }

    async function runSimulation(action) {
      const cycle = document.getElementById("cyclePicker").value;
      const asOf = document.getElementById("simAsOfDate")?.value || todayStr;
      const labels = {
        PAY_ON_TIME: \`Simulate On-Time Payment for ALL authorized members in \${cycle}?\`,
        MARK_MISSED_AND_FINE: \`Simulate Missed Payment & apply fines for ALL authorized members in \${cycle} as of \${asOf}?\`,
        SIMULATE_ABSENCE: \`Simulate Meeting Absence & ₹100 A/F for sample members in \${cycle}?\`,
        SIMULATE_PAYMENT_REQUEST: \`Simulate a member PhonePe payment submission for \${cycle} into Admin Verification Queue?\`,
        GENERATE_CYCLE: \`Sync cycle \${cycle} demands & fines as of \${asOf}?\`
      };
      if (!confirm(labels[action] || labels.GENERATE_CYCLE)) return;

      const res = await api("/api/admin/simulate", "POST", { action, cycle, as_of_date: asOf });
      if (res.error) return alert(res.error);
      alert(res.message);
      loadApp();
    }

    async function createDummyMembers() {
      const count = Number(document.getElementById("simDummyCount")?.value || 12);
      const initSav = Number(document.getElementById("simDummySavings")?.value || 10000);
      const withLoans = Boolean(document.getElementById("simDummyWithLoans")?.checked);
      const cycle = document.getElementById("cyclePicker").value;
      const asOf = document.getElementById("simAsOfDate")?.value || todayStr;

      if (!confirm(\`Create/sync \${count} dummy members (with ₹\${initSav.toLocaleString("en-IN")} savings\${withLoans ? ' + sample EMI & 1% loans' : ''}) for simulation?\`)) return;

      const res = await api("/api/admin/simulate", "POST", {
        action: "CREATE_DUMMY_MEMBERS",
        cycle,
        as_of_date: asOf,
        count,
        initial_savings: initSav,
        with_loans: withLoans
      });
      if (res.error) return alert(res.error);
      alert(res.message);
      loadApp();
    }

    async function reviewPaymentRequest(reqId, action) {
      let notes = "";
      if (action === "REJECT") {
        notes = prompt("Enter reason for rejecting this payment reference:");
        if (notes === null) return;
      } else {
        if (!confirm("Verify and Approve this payment into the member's monthly ledger?")) return;
        notes = "Verified & Approved by Admin";
      }
      const res = await api("/api/admin/payment-requests/review", "POST", {
        request_id: reqId,
        action,
        review_notes: notes
      });
      if (res.error) return alert(res.error);
      alert(action === "APPROVE" ? "Payment verified, approved, and credited to ledger!" : "Payment request rejected.");
      loadApp();
    }

    function openMemberPayModal() {
      if (!STATE || !STATE.myProfile) return;
      const d = STATE.myProfile.currentCycleDemand;
      const cycle = STATE.cycle;
      document.getElementById("memPayCycleLabel").innerText = cycle;

      let netDue = 0;
      if (d) {
        netDue = Math.max(0, (d.saving_due || 0) - (d.saving_paid || 0))
          + Math.max(0, (d.loan_principal_due || 0) - (d.loan_principal_paid || 0))
          + Math.max(0, (d.loan_interest_due || 0) - (d.loan_interest_paid || 0))
          + Math.max(0, (d.late_penalty_due || 0) - (d.late_penalty_paid || 0))
          + Math.max(0, (d.absence_fine_due || 0) - (d.absence_fine_paid || 0));
      }
      document.getElementById("memPayAmount").value = netDue || (STATE.settings?.monthly_saving_amount || 1000);
      document.getElementById("memPayRefId").value = "";
      document.getElementById("memPayNotes").value = "";

      const rzpKey = (STATE.settings && STATE.settings.razorpay_key_id) ? STATE.settings.razorpay_key_id.trim() : "";
      const btnRzp = document.getElementById("btnPayRazorpay");
      const rzpPill = document.getElementById("rzpStatusPill");
      const rzpHelp = document.getElementById("rzpHelperText");
      if (rzpKey) {
        rzpPill.innerText = "Live Ready";
        rzpPill.className = "px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800";
        rzpHelp.innerText = "Pay instantly via UPI, PhonePe, Card, or NetBanking using Razorpay Checkout.";
        btnRzp.disabled = false;
        btnRzp.classList.remove("opacity-50", "cursor-not-allowed");
      } else {
        rzpPill.innerText = "Coming Soon";
        rzpPill.className = "px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800";
        rzpHelp.innerText = "Razorpay Gateway is awaiting Admin Key setup. Pay via PhonePe / UPI / Cash and submit your Reference ID below.";
        btnRzp.disabled = false;
      }

      const m = document.getElementById("memberPayModal");
      m.classList.remove("hidden");
      m.classList.add("flex");
    }

    function closeMemberPayModal() {
      const m = document.getElementById("memberPayModal");
      m.classList.add("hidden");
      m.classList.remove("flex");
    }

    async function payViaRazorpay() {
      const amt = Number(document.getElementById("memPayAmount").value || 0);
      if (amt <= 0) return alert("Enter a valid payment amount.");

      const orderRes = await api("/api/member/razorpay-order", "POST", { amount: amt });
      if (orderRes.error) {
        return alert(orderRes.error);
      }

      if (!window.Razorpay) {
        return alert("Razorpay checkout script is still loading. Please try again in a second or submit Reference ID manually.");
      }

      const options = {
        key: orderRes.key_id,
        amount: orderRes.amount,
        currency: "INR",
        name: STATE.settings?.group_name || "Pragati Ledger",
        description: \`Monthly Dues for \${STATE.cycle}\`,
        order_id: orderRes.order_id,
        prefill: {
          name: STATE.myProfile?.member?.name || "",
          email: STATE.myProfile?.member?.email || "",
          contact: STATE.myProfile?.member?.phone || ""
        },
        handler: async function (response) {
          await api("/api/member/payment-request", "POST", {
            cycle_month: STATE.cycle,
            payment_mode: "RAZORPAY",
            reference_id: response.razorpay_payment_id,
            razorpay_order_id: response.razorpay_order_id,
            razorpay_payment_id: response.razorpay_payment_id,
            amount: amt,
            notes: "Paid Online via Razorpay Checkout"
          });
          closeMemberPayModal();
          alert("Razorpay Payment Successful! Submitted for Admin verification.");
          loadApp();
        }
      };
      const rzp = new window.Razorpay(options);
      rzp.open();
    }

    async function submitMemberPaymentRequest() {
      const mode = document.getElementById("memPayMode").value;
      const amt = Number(document.getElementById("memPayAmount").value || 0);
      const refId = document.getElementById("memPayRefId").value.trim();
      const notes = document.getElementById("memPayNotes").value.trim();

      if (amt <= 0) return alert("Please enter a valid payment amount.");
      if (mode !== "CASH" && !refId) return alert("Please enter the PhonePe / UPI / Bank / Razorpay Reference ID.");

      const res = await api("/api/member/payment-request", "POST", {
        cycle_month: STATE.cycle,
        payment_mode: mode,
        reference_id: refId,
        amount: amt,
        notes
      });
      if (res.error) return alert(res.error);
      closeMemberPayModal();
      alert("Payment Reference submitted! Once the Admin verifies and approves it, your ledger will update automatically.");
      loadApp();
    }

    async function openSimLoanRepayPrompt() {
      const activeLoans = (STATE && STATE.loans) ? STATE.loans : [];
      if (activeLoans.length === 0) return alert("No active loans found to simulate repayment.");
      const listStr = activeLoans.map((l, idx) => \`\${idx + 1}. \${l.member_name} (\${l.loan_type}, Outst: ₹\${l.outstanding_principal})\`).join("\\n");
      const pick = prompt(\`Select loan number to simulate repayment:\\n\\n\${listStr}\`, "1");
      if (!pick) return;
      const loan = activeLoans[Number(pick) - 1];
      if (!loan) return alert("Invalid selection.");
      const amtStr = prompt(\`Enter repayment amount for \${loan.member_name} (Outstanding: ₹\${loan.outstanding_principal}):\`, String(loan.outstanding_principal));
      if (!amtStr) return;
      const amt = Number(amtStr);
      if (!amt || amt <= 0) return alert("Invalid repayment amount.");

      const cycle = document.getElementById("cyclePicker").value;
      const asOf = document.getElementById("simAsOfDate")?.value || todayStr;
      const res = await api("/api/admin/simulate", "POST", {
        action: "SIMULATE_LOAN_REPAYMENT",
        cycle,
        as_of_date: asOf,
        loan_id: loan.id,
        amount: amt
      });
      if (res.error) return alert(res.error);
      alert(res.message);
      loadApp();
    }

    let HIST_ROWS = [];

    async function downloadHistoricalTemplate() {
      const headers = {};
      if (AUTH_TOKEN) headers["X-Auth-Token"] = AUTH_TOKEN;
      if (ADMIN_PIN) headers["X-Admin-Pin"] = ADMIN_PIN;
      const res = await fetch("/api/historical/template", { headers });
      if (!res.ok) return alert("Failed to download template.");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "pragati_historical_template.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    function loadCurrentIntoHistoricalEditor() {
      if (!STATE || !STATE.members) return;
      HIST_ROWS = STATE.members.map(m => {
        const emi = (STATE.loans || []).find(l => l.member_id === m.id && l.loan_type === "EMI");
        const flex = (STATE.loans || []).find(l => l.member_id === m.id && l.loan_type === "FLEX");
        return {
          member_name: m.name || "",
          email: m.email || "",
          phone: m.phone || "",
          historical_savings: Number(m.historical_savings || 0),
          emi_loan_original: emi ? Number(emi.principal_amount) : 0,
          emi_loan_outstanding: emi ? Number(emi.outstanding_principal) : 0,
          emi_monthly_installment: emi ? Number(emi.emi_amount) : 0,
          emi_rate_pa: emi ? Number(emi.interest_rate) : 10,
          emi_tenure_months: emi ? Number(emi.tenure_months) : 12,
          emi_start_date: emi ? emi.start_date : "2026-12-15",
          flex_loan_original: flex ? Number(flex.principal_amount) : 0,
          flex_loan_outstanding: flex ? Number(flex.outstanding_principal) : 0,
          flex_rate_pm: flex ? Number(flex.interest_rate) : 1,
          flex_start_date: flex ? flex.start_date : "2026-12-15",
          opening_pending_savings: 0,
          opening_pending_penalty: 0,
          opening_absence_fine: 0,
          notes: ""
        };
      });
      renderHistoricalPreview();
    }

    function parseCsvText(text) {
      const lines = text.replace(/\\r\\n/g, "\\n").replace(/\\r/g, "\\n").split("\\n").filter(l => l.trim().length > 0);
      if (lines.length < 2) return [];
      const splitRow = (line) => {
        const res = [];
        let cur = "", inQ = false;
        for (let i = 0; i < line.length; i++) {
          const ch = line[i];
          if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
          else if (ch === '"') { inQ = !inQ; }
          else if (ch === ',' && !inQ) { res.push(cur); cur = ""; }
          else { cur += ch; }
        }
        res.push(cur);
        return res;
      };
      const headers = splitRow(lines[0]).map(h => h.trim());
      return lines.slice(1).map(line => {
        const vals = splitRow(line);
        const obj = {};
        headers.forEach((h, i) => { obj[h] = (vals[i] !== undefined ? vals[i].trim() : ""); });
        return obj;
      });
    }

    let HIST_MONTHLY_ROWS = [];

    function switchImportGrid(mode) {
      const pBase = document.getElementById("histBaselineGridPanel");
      const pMonth = document.getElementById("histMonthlyGridPanel");
      const bBase = document.getElementById("btnGridModeBaseline");
      const bMonth = document.getElementById("btnGridModeMonthly");
      if (mode === "monthly") {
        pBase.classList.add("hidden");
        pMonth.classList.remove("hidden");
        bMonth.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold bg-emerald-600 text-white shadow-sm";
        bBase.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold bg-slate-100 text-slate-700 hover:bg-slate-200";
        populateMonthlyMemberFilter();
        renderMonthlyGrid();
      } else {
        pMonth.classList.add("hidden");
        pBase.classList.remove("hidden");
        bBase.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold bg-emerald-600 text-white shadow-sm";
        bMonth.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold bg-slate-100 text-slate-700 hover:bg-slate-200";
      }
    }

    function downloadHistoricalExcelWorkbook() {
      if (!window.XLSX) {
        return alert("Excel library is still loading. Please try again in a second or use CSV Download.");
      }
      const members = (STATE && STATE.members && STATE.members.length > 0)
        ? STATE.members
        : [
            "Devaraj", "Lokesh", "Mahesh N", "Ramakrishna",
            "Satish", "Nitish", "Santhosha", "Shivakumar",
            "Shivaraju", "Somegowda", "Sunilkumar", "Vinod Kumar"
          ].map(n => ({ name: n, email: n.toLowerCase().replace(/[^a-z0-9]/g, "") + "@gmail.com", phone: "", historical_savings: 0 }));

      const summaryRows = members.map(m => {
        const emi = (STATE && STATE.loans || []).find(l => l.member_id === m.id && l.loan_type === "EMI");
        const flex = (STATE && STATE.loans || []).find(l => l.member_id === m.id && l.loan_type === "FLEX");
        return {
          member_name: m.name,
          email: m.email || "",
          phone: m.phone || "",
          historical_savings: Number(m.historical_savings || 0),
          emi_loan_original: emi ? emi.principal_amount : 0,
          emi_loan_outstanding: emi ? emi.outstanding_principal : 0,
          emi_monthly_installment: emi ? emi.emi_amount : 0,
          emi_rate_pa: emi ? emi.interest_rate : 10,
          emi_tenure_months: emi ? emi.tenure_months : 12,
          emi_start_date: emi ? emi.start_date : "2015-09-15",
          flex_loan_original: flex ? flex.principal_amount : 0,
          flex_loan_outstanding: flex ? flex.outstanding_principal : 0,
          flex_rate_pm: flex ? flex.interest_rate : 1,
          flex_start_date: flex ? flex.start_date : "2020-01-15",
          opening_pending_savings: 0,
          opening_pending_penalty: 0,
          opening_absence_fine: 0,
          notes: "Baseline up to Dec 2026"
        };
      });

      const monthlySampleRows = [
        {
          cycle_month: "2015-09",
          member_name: members[0].name,
          email: members[0].email,
          attended: 1,
          saving_paid: 1000,
          loan_principal_paid: 2500,
          loan_interest_paid: 250,
          late_penalty_paid: 0,
          absence_fine_paid: 0,
          notes: "Sep 2015 start: Rs 30,000 EMI Loan era (No Monthly 1% Loan)"
        },
        {
          cycle_month: "2020-01",
          member_name: members[0].name,
          email: members[0].email,
          attended: 1,
          saving_paid: 1000,
          loan_principal_paid: 0,
          loan_interest_paid: 500,
          late_penalty_paid: 0,
          absence_fine_paid: 0,
          notes: "2020: 1% Monthly Loan introduced"
        }
      ];

      const wb = XLSX.utils.book_new();
      const ws1 = XLSX.utils.json_to_sheet(summaryRows);
      const ws2 = XLSX.utils.json_to_sheet(monthlySampleRows);
      XLSX.utils.book_append_sheet(wb, ws1, "Member_Summary");
      XLSX.utils.book_append_sheet(wb, ws2, "Monthly_Ledger_2015_2026");
      XLSX.writeFile(wb, "Pragati_Historical_2015_2026.xlsx");
    }

    function normalizeBaselineRows(parsed) {
      return parsed.map(r => ({
        member_name: r.member_name || "",
        email: r.email || "",
        phone: r.phone || "",
        historical_savings: Number(r.historical_savings || 0),
        emi_loan_original: Number(r.emi_loan_original || 0),
        emi_loan_outstanding: Number(r.emi_loan_outstanding || 0),
        emi_monthly_installment: Number(r.emi_monthly_installment || 0),
        emi_rate_pa: Number(r.emi_rate_pa || 10),
        emi_tenure_months: Number(r.emi_tenure_months || 12),
        emi_start_date: r.emi_start_date || "2015-09-15",
        flex_loan_original: Number(r.flex_loan_original || 0),
        flex_loan_outstanding: Number(r.flex_loan_outstanding || 0),
        flex_rate_pm: Number(r.flex_rate_pm || 1),
        flex_start_date: r.flex_start_date || "2020-01-15",
        opening_pending_savings: Number(r.opening_pending_savings || 0),
        opening_pending_penalty: Number(r.opening_pending_penalty || 0),
        opening_absence_fine: Number(r.opening_absence_fine || 0),
        notes: r.notes || ""
      }));
    }

    function handleHistoricalCsvFile(input) {
      const file = input.files && input.files[0];
      if (!file) return;
      const isExcel = /\\.(xlsx|xls)$/i.test(file.name);
      const reader = new FileReader();

      if (isExcel) {
        if (!window.XLSX) return alert("Excel parser is still loading. Please try again in a second.");
        reader.onload = (e) => {
          const wb = XLSX.read(new Uint8Array(e.target.result), { type: "array" });
          let loadedAny = false;

          const sumSheetName = wb.SheetNames.find(n => n.toLowerCase().includes("summary")) || wb.SheetNames[0];
          if (sumSheetName) {
            const sumRows = XLSX.utils.sheet_to_json(wb.Sheets[sumSheetName], { defval: "" });
            if (sumRows.length > 0 && sumRows[0].member_name !== undefined && sumRows[0].cycle_month === undefined) {
              HIST_ROWS = normalizeBaselineRows(sumRows);
              renderHistoricalPreview();
              loadedAny = true;
            }
          }

          const monSheetName = wb.SheetNames.find(n => n.toLowerCase().includes("monthly")) || (wb.SheetNames.length > 1 ? wb.SheetNames[1] : null);
          if (monSheetName) {
            const monRows = XLSX.utils.sheet_to_json(wb.Sheets[monSheetName], { defval: "" });
            if (monRows.length > 0 && monRows[0].cycle_month !== undefined) {
              HIST_MONTHLY_ROWS = monRows.map(r => ({
                cycle_month: String(r.cycle_month || "").trim(),
                member_name: String(r.member_name || "").trim(),
                email: String(r.email || "").trim(),
                attended: r.attended !== "" ? Number(r.attended) : 1,
                saving_paid: Number(r.saving_paid || 0),
                loan_principal_paid: Number(r.loan_principal_paid || 0),
                loan_interest_paid: Number(r.loan_interest_paid || 0),
                late_penalty_paid: Number(r.late_penalty_paid || 0),
                absence_fine_paid: Number(r.absence_fine_paid || 0),
              }));
              populateMonthlyMemberFilter();
              renderMonthlyGrid();
              if (!loadedAny) switchImportGrid("monthly");
              loadedAny = true;
            }
          }
          if (!loadedAny) alert("Could not find valid Member_Summary or Monthly_Ledger columns in Excel file.");
        };
        reader.readAsArrayBuffer(file);
      } else {
        reader.onload = (e) => {
          const parsed = parseCsvText(e.target.result);
          if (parsed.length === 0) return alert("CSV file has no data rows.");
          if (parsed[0].cycle_month !== undefined) {
            HIST_MONTHLY_ROWS = parsed.map(r => ({
              cycle_month: r.cycle_month || "",
              member_name: r.member_name || "",
              email: r.email || "",
              attended: r.attended !== "" ? Number(r.attended) : 1,
              saving_paid: Number(r.saving_paid || 0),
              loan_principal_paid: Number(r.loan_principal_paid || 0),
              loan_interest_paid: Number(r.loan_interest_paid || 0),
              late_penalty_paid: Number(r.late_penalty_paid || 0),
              absence_fine_paid: Number(r.absence_fine_paid || 0),
            }));
            switchImportGrid("monthly");
          } else {
            HIST_ROWS = normalizeBaselineRows(parsed);
            renderHistoricalPreview();
          }
        };
        reader.readAsText(file);
      }
    }

    function handleExcelPasteBaseline(e) {
      const text = (e.clipboardData || window.clipboardData)?.getData("text");
      if (!text || (!text.includes("\\t") && !text.includes("\\n"))) return;
      const lines = text.replace(/\\r\\n/g, "\\n").replace(/\\r/g, "\\n").split("\\n").filter(l => l.trim());
      if (lines.length === 0) return;
      const firstCols = lines[0].split("\\t");
      if (firstCols.length < 3) return;
      e.preventDefault();

      const pastedRows = lines.map(line => {
        const c = line.split("\\t").map(x => x.trim());
        if (c[0].toLowerCase().includes("member_name") || c[0].toLowerCase() === "name") return null;
        return {
          member_name: c[0] || "",
          email: c[1] || "",
          phone: "",
          historical_savings: Number(c[2] || 0),
          emi_loan_original: Number(c[3] || 0),
          emi_loan_outstanding: Number(c[4] || 0),
          emi_monthly_installment: Number(c[5] || 0),
          emi_rate_pa: 10,
          emi_tenure_months: 12,
          emi_start_date: "2015-09-15",
          flex_loan_original: Number(c[6] || 0),
          flex_loan_outstanding: Number(c[7] || 0),
          flex_rate_pm: 1,
          flex_start_date: "2020-01-15",
          opening_pending_savings: Number(c[8] || 0),
          opening_pending_penalty: Number(c[9] || 0),
          opening_absence_fine: 0,
          notes: "Pasted from Excel"
        };
      }).filter(Boolean);

      if (pastedRows.length > 0) {
        HIST_ROWS = pastedRows;
        renderHistoricalPreview();
      }
    }

    function renderHistoricalPreview() {
      const tbody = document.getElementById("histPreviewBody");
      const tfoot = document.getElementById("histBaselineFoot");
      if (!tbody) return;
      if (HIST_ROWS.length === 0) {
        tbody.innerHTML = \`<tr><td colspan="12" class="px-4 py-4 text-center text-slate-400">Upload Excel/CSV, paste from Excel, or click "Load Current DB" / "+ Add Member Row".</td></tr>\`;
        if (tfoot) tfoot.innerHTML = "";
        return;
      }

      let sumSav = 0, sumEmiOrig = 0, sumEmiOut = 0, sumEmiMo = 0, sumFlexOrig = 0, sumFlexOut = 0, sumOpenSav = 0, sumOpenPen = 0;

      tbody.innerHTML = HIST_ROWS.map((r, i) => {
        sumSav += Number(r.historical_savings || 0);
        sumEmiOrig += Number(r.emi_loan_original || 0);
        sumEmiOut += Number(r.emi_loan_outstanding || 0);
        sumEmiMo += Number(r.emi_monthly_installment || 0);
        sumFlexOrig += Number(r.flex_loan_original || 0);
        sumFlexOut += Number(r.flex_loan_outstanding || 0);
        sumOpenSav += Number(r.opening_pending_savings || 0);
        sumOpenPen += Number(r.opening_pending_penalty || 0);

        return \`<tr class="hover:bg-slate-50">
          <td class="px-2 py-1 border border-slate-200 text-slate-400 font-mono text-center">\${i + 1}</td>
          <td class="p-0.5 border border-slate-200"><input value="\${(r.member_name || '').replace(/"/g, '&quot;')}" onchange="updateHistCell(\${i}, 'member_name', this.value)" class="w-28 px-1.5 py-1 focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input value="\${(r.email || '').replace(/"/g, '&quot;')}" onchange="updateHistCell(\${i}, 'email', this.value)" class="w-36 px-1.5 py-1 font-mono focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.historical_savings}" onchange="updateHistCell(\${i}, 'historical_savings', Number(this.value)); renderHistoricalPreview()" class="w-24 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.emi_loan_original}" onchange="updateHistCell(\${i}, 'emi_loan_original', Number(this.value)); renderHistoricalPreview()" class="w-24 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.emi_loan_outstanding}" onchange="updateHistCell(\${i}, 'emi_loan_outstanding', Number(this.value)); renderHistoricalPreview()" class="w-24 px-1.5 py-1 text-right font-bold text-amber-800 focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.emi_monthly_installment}" onchange="updateHistCell(\${i}, 'emi_monthly_installment', Number(this.value)); renderHistoricalPreview()" class="w-20 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.flex_loan_original || 0}" onchange="updateHistCell(\${i}, 'flex_loan_original', Number(this.value)); renderHistoricalPreview()" class="w-24 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.flex_loan_outstanding}" onchange="updateHistCell(\${i}, 'flex_loan_outstanding', Number(this.value)); renderHistoricalPreview()" class="w-24 px-1.5 py-1 text-right font-bold text-purple-800 focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.opening_pending_savings}" onchange="updateHistCell(\${i}, 'opening_pending_savings', Number(this.value)); renderHistoricalPreview()" class="w-20 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.opening_pending_penalty}" onchange="updateHistCell(\${i}, 'opening_pending_penalty', Number(this.value)); renderHistoricalPreview()" class="w-20 px-1.5 py-1 text-right focus:bg-indigo-50 outline-none" /></td>
          <td class="px-2 py-1 border border-slate-200 text-center"><button onclick="removeHistoricalRow(\${i})" class="text-red-600 hover:underline font-bold">&times;</button></td>
        </tr>\`;
      }).join("");

      if (tfoot) {
        tfoot.innerHTML = \`<tr>
          <td colspan="3" class="px-2 py-2 border border-slate-300 text-right uppercase">Totals (\${HIST_ROWS.length} Members):</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumSav.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumEmiOrig.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right text-amber-800">₹\${sumEmiOut.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumEmiMo.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumFlexOrig.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right text-purple-800">₹\${sumFlexOut.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumOpenSav.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300 text-right">₹\${sumOpenPen.toLocaleString("en-IN")}</td>
          <td class="px-2 py-2 border border-slate-300"></td>
        </tr>\`;
      }
    }

    function populateMonthlyMemberFilter() {
      const sel = document.getElementById("histMonthFilterMember");
      if (!sel) return;
      const names = [...new Set(HIST_MONTHLY_ROWS.map(r => r.member_name).filter(Boolean))].sort();
      sel.innerHTML = '<option value="ALL">All Members</option>' + names.map(n => \`<option value="\${n}">\${n}</option>\`).join("");
    }

    function generateMonthlyHistoryMatrix() {
      const fromStr = document.getElementById("genFromMonth").value || "2015-09";
      const toStr = document.getElementById("genToMonth").value || "2026-12";
      const defSav = Number(document.getElementById("genDefaultSav").value || 1000);

      const members = (HIST_ROWS.length > 0 ? HIST_ROWS : (STATE && STATE.members ? STATE.members.map(m => ({ member_name: m.name, email: m.email })) : []));
      if (members.length === 0) {
        return alert("Please add/load members first (e.g. in Member Baseline Grid or Members tab).");
      }

      const [fy, fm] = fromStr.split("-").map(Number);
      const [ty, tm] = toStr.split("-").map(Number);
      const cycles = [];
      let cy = fy, cm = fm;
      while (cy < ty || (cy === ty && cm <= tm)) {
        cycles.push(\`\${cy}-\${String(cm).padStart(2, "0")}\`);
        cm++;
        if (cm > 12) { cm = 1; cy++; }
      }

      if (cycles.length > 200) return alert("Range too large (max 200 months).");
      HIST_MONTHLY_ROWS = [];
      for (const c of cycles) {
        for (const m of members) {
          HIST_MONTHLY_ROWS.push({
            cycle_month: c,
            member_name: m.member_name,
            email: m.email || "",
            attended: 1,
            saving_paid: defSav,
            loan_principal_paid: 0,
            loan_interest_paid: 0,
            late_penalty_paid: 0,
            absence_fine_paid: 0
          });
        }
      }
      populateMonthlyMemberFilter();
      renderMonthlyGrid();
      alert(\`Generated \${HIST_MONTHLY_ROWS.length} monthly rows (\${cycles.length} months × \${members.length} members). Filter by Year or Member to edit specific EMI/1% Loan entries!\`);
    }

    function renderMonthlyGrid() {
      const tbody = document.getElementById("histMonthlyBody");
      const statsLbl = document.getElementById("histMonthlyStatsLabel");
      if (!tbody) return;
      const yr = document.getElementById("histMonthFilterYear")?.value || "ALL";
      const mem = document.getElementById("histMonthFilterMember")?.value || "ALL";

      const filtered = [];
      HIST_MONTHLY_ROWS.forEach((r, idx) => {
        if (yr !== "ALL" && !r.cycle_month.startsWith(yr)) return;
        if (mem !== "ALL" && r.member_name !== mem) return;
        filtered.push({ r, idx });
      });

      if (statsLbl) statsLbl.innerText = \`Showing \${Math.min(filtered.length, 300)} of \${filtered.length} filtered rows (\${HIST_MONTHLY_ROWS.length} total)\`;

      if (filtered.length === 0) {
        tbody.innerHTML = \`<tr><td colspan="9" class="px-4 py-4 text-center text-slate-400">No monthly rows match filter. Click "⚡ Generate Monthly Rows" or upload an Excel file.</td></tr>\`;
        return;
      }

      tbody.innerHTML = filtered.slice(0, 300).map(({ r, idx }) => \`<tr class="hover:bg-slate-50">
        <td class="px-2 py-1 border border-slate-200 font-mono font-bold">\${r.cycle_month}</td>
        <td class="px-2 py-1 border border-slate-200 font-semibold">\${r.member_name}</td>
        <td class="px-2 py-1 border border-slate-200 text-center">
          <input type="checkbox" \${r.attended ? 'checked' : ''} onchange="HIST_MONTHLY_ROWS[\${idx}].attended = this.checked ? 1 : 0" class="w-3.5 h-3.5 accent-emerald-600" />
        </td>
        <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.saving_paid}" onchange="HIST_MONTHLY_ROWS[\${idx}].saving_paid = Number(this.value)" class="w-20 px-1 py-0.5 text-right outline-none focus:bg-indigo-50" /></td>
        <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.loan_principal_paid}" onchange="HIST_MONTHLY_ROWS[\${idx}].loan_principal_paid = Number(this.value)" class="w-20 px-1 py-0.5 text-right outline-none focus:bg-indigo-50" /></td>
        <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.loan_interest_paid}" onchange="HIST_MONTHLY_ROWS[\${idx}].loan_interest_paid = Number(this.value)" class="w-20 px-1 py-0.5 text-right outline-none focus:bg-indigo-50" /></td>
        <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.late_penalty_paid}" onchange="HIST_MONTHLY_ROWS[\${idx}].late_penalty_paid = Number(this.value)" class="w-16 px-1 py-0.5 text-right outline-none focus:bg-indigo-50" /></td>
        <td class="p-0.5 border border-slate-200"><input type="number" value="\${r.absence_fine_paid}" onchange="HIST_MONTHLY_ROWS[\${idx}].absence_fine_paid = Number(this.value)" class="w-16 px-1 py-0.5 text-right outline-none focus:bg-indigo-50" /></td>
        <td class="px-2 py-1 border border-slate-200 text-center"><button onclick="HIST_MONTHLY_ROWS.splice(\${idx}, 1); renderMonthlyGrid();" class="text-red-600 font-bold">&times;</button></td>
      </tr>\`).join("");
    }

    async function submitMonthlyHistoricalImport() {
      if (HIST_MONTHLY_ROWS.length === 0) return alert("No monthly history rows to import.");
      const zeroHistSav = Boolean(document.getElementById("histZeroSummarySav")?.checked);
      if (!confirm(\`Import \${HIST_MONTHLY_ROWS.length} monthly ledger rows into database?\\n(This will update historical months prior to your Ledger Start Month.)\`)) return;

      const res = await api("/api/historical/import-monthly", "POST", {
        rows: HIST_MONTHLY_ROWS,
        clear_pre_start_ledger: true,
        zero_historical_savings: zeroHistSav
      });
      if (res.error) return alert(res.error);
      alert(\`Monthly History Imported! \${res.rows_imported} rows across \${res.members_count} members.\`);
      loadApp();
    }

    function updateHistCell(idx, key, val) {
      if (HIST_ROWS[idx]) HIST_ROWS[idx][key] = val;
    }

    function addBlankHistoricalRow() {
      HIST_ROWS.push({
        member_name: "", email: "", phone: "", historical_savings: 0,
        emi_loan_original: 0, emi_loan_outstanding: 0, emi_monthly_installment: 0, emi_rate_pa: 10, emi_tenure_months: 12, emi_start_date: "2026-12-15",
        flex_loan_original: 0, flex_loan_outstanding: 0, flex_rate_pm: 1, flex_start_date: "2026-12-15",
        opening_pending_savings: 0, opening_pending_penalty: 0, opening_absence_fine: 0, notes: ""
      });
      renderHistoricalPreview();
    }

    function removeHistoricalRow(idx) {
      HIST_ROWS.splice(idx, 1);
      renderHistoricalPreview();
    }

    async function submitHistoricalImport() {
      if (HIST_ROWS.length === 0) return alert("No rows to import.");
      const startMonth = document.getElementById("histStartMonth").value || "2027-01";
      const openingCash = Number(document.getElementById("histOpeningCash").value || 0);
      const replaceLoans = document.getElementById("histReplaceLoans").checked;

      if (!confirm(\`Import \${HIST_ROWS.length} historical member records starting from \${startMonth}?\`)) return;

      const res = await api("/api/historical/import", "POST", {
        rows: HIST_ROWS,
        ledger_start_month: startMonth,
        opening_cash_adjustment: openingCash,
        replace_existing_loans: replaceLoans
      });
      if (res.error) return alert(res.error);
      alert(\`Historical Import Successful! Members: \${res.members_imported}, Active Loans: \${res.loans_imported}, Start Month: \${res.ledger_start_month}\`);
      document.getElementById("cyclePicker").value = res.ledger_start_month;
      updateCyclePickerLabel();
      loadApp();
    }

    function recalcDenominationTally() {
      const n500 = Number(document.getElementById("den500")?.value || 0) * 500;
      const n200 = Number(document.getElementById("den200")?.value || 0) * 200;
      const n100 = Number(document.getElementById("den100")?.value || 0) * 100;
      const n50 = Number(document.getElementById("den50")?.value || 0) * 50;
      const n20 = Number(document.getElementById("den20")?.value || 0) * 20;
      const n10 = Number(document.getElementById("den10")?.value || 0) * 10;
      const bank = Number(document.getElementById("denBank")?.value || 0);
      const counted = n500 + n200 + n100 + n50 + n20 + n10 + bank;

      const elCounted = document.getElementById("denTotalCounted");
      if (elCounted) elCounted.innerText = "₹" + counted.toLocaleString("en-IN");

      const banner = document.getElementById("denDiffBanner");
      if (!banner || !STATE || !STATE.tallySummary) return;

      const targetMode = document.getElementById("denCompareTarget")?.value || "COLLECTION";
      const expected = targetMode === "CLOSING"
        ? STATE.tallySummary.closingCashBalance
        : STATE.tallySummary.cycleTotalCollection;
      const diff = counted - expected;

      if (counted === 0 && expected === 0) {
        banner.innerText = "No collections yet in this cycle (₹0)";
        banner.className = "p-2.5 rounded-lg font-bold text-center bg-slate-200 text-slate-700";
      } else if (diff === 0) {
        banner.innerText = \`✅ TALLIED! Matches ₹\${expected.toLocaleString("en-IN")} exactly (₹0 difference)\`;
        banner.className = "p-2.5 rounded-lg font-bold text-center bg-emerald-100 text-emerald-900 border border-emerald-300";
      } else {
        banner.innerText = \`⚠️ Difference: \${diff > 0 ? '+' : '-'}₹\${Math.abs(diff).toLocaleString("en-IN")} (Expected: ₹\${expected.toLocaleString("en-IN")})\`;
        banner.className = "p-2.5 rounded-lg font-bold text-center bg-amber-100 text-amber-900 border border-amber-300";
      }
    }

    async function saveMeetingDay() {
      const day = Number(document.getElementById("cfgMeetingDay").value);
      const eff = document.getElementById("cfgMeetingEffectiveFrom").value;
      if (!day || day < 1 || day > 28) return alert("Meeting day must be between 1 and 28.");
      if (!eff) return alert("Please select a future Effective From month.");

      const res = await api("/api/settings/meeting-day", "POST", { meeting_day: day, effective_from: eff });
      if (res.error) return alert(res.error);
      alert(\`Future meeting date scheduled: \${day}th of each month starting \${eff}.\`);
      loadApp();
    }

    function openClearAllModal() {
      if (!confirm("⚠️ WARNING (Confirmation 1 of 2):\\n\\nAre you sure you want to clear all club ledger, loans, payments, and audit data?")) {
        return;
      }
      document.getElementById("clearConfirmPhrase").value = "";
      document.getElementById("clearAdminPassword").value = "";
      document.getElementById("clearIncludeMembers").checked = false;
      const m = document.getElementById("clearAllModal");
      m.classList.remove("hidden");
      m.classList.add("flex");
    }

    function closeClearAllModal() {
      const m = document.getElementById("clearAllModal");
      m.classList.add("hidden");
      m.classList.remove("flex");
    }

    async function submitClearAllData() {
      const phrase = document.getElementById("clearConfirmPhrase").value.trim();
      const pwd = document.getElementById("clearAdminPassword").value;
      const includeMembers = document.getElementById("clearIncludeMembers").checked;

      if (phrase !== "CLEAR ALL DATA") {
        return alert("Please type CLEAR ALL DATA exactly in uppercase to confirm.");
      }
      if (!pwd) return alert("Please enter your Admin Password.");

      const res = await api("/api/admin/clear-all-data", "POST", {
        confirm_phrase: phrase,
        admin_password: pwd,
        include_members: includeMembers
      });
      if (res.error) return alert(res.error);

      closeClearAllModal();
      alert("All club simulation & ledger data has been cleared cleanly.");
      loadApp();
    }

    async function sendEmails() {
      const cycle = document.getElementById("cyclePicker").value;
      if (!confirm(\`Send monthly payment statement emails to all pending members for cycle \${cycle}?\`)) return;
      const res = await api("/api/notify-emails", "POST", { cycle });
      if (res.error) return alert(res.error);
      alert(\`Emails Sent Successfully: \${res.emails_sent}\`);
    }
  </script>
</body>
</html>`;
