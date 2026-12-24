# Saathi Chat – video call prototype

Flask + SQLite mobile web app. This is a development prototype, not a live or production-ready service.

## Included
- Existing registration, manual selfie review, chat, contact-sharing filter, report and admin ban.
- Manual separate 18+ approval flag for video. Admin must independently verify age before approving; no automatic age check is included.
- WebRTC peer-to-peer video with invitation and acceptance, camera/microphone permissions, server-side call state and time windows.
- First 60 seconds free, warning in final 10 seconds, then 50 purchased tokens for 300 additional seconds. A ₹50 Razorpay purchase credits 250 tokens after signature and captured payment checks. Each paid call costs 50 tokens (₹10 equivalent).
- Browser must remain open. Incoming calls are polled on home page. Both users must have 18+ approval and selfie verification.

## Setup
Python 3.10+; install requirements in a virtual environment: `pip install -r requirements.txt`.
Set `SECRET_KEY` to a persistent random secret, `ADMIN_EMAIL` and `ADMIN_PASSWORD` to create the initial admin account. Use `python app.py` for local development, then visit http://localhost:5000. Camera requires HTTPS or localhost. For deployment use a production server and HTTPS; set `HTTPS=1`.

Set `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` in the server environment for checkout. Configure capture in Razorpay. Never put the secret in the browser. Only the caller can pay. Payment must be captured and confirmed within 180 seconds of the free period ending; otherwise contact admin. The prototype does not implement refunds, webhook reconciliation, receipts, or automated payment retries. Test with gateway test credentials before accepting money.

For calls across networks configure a TURN service using `TURN_URL`, `TURN_USERNAME`, `TURN_PASSWORD` (static credentials are exposed to clients; use short-lived credentials for production). STUN alone does not work on all networks. WebRTC media flows peer-to-peer or via TURN; timer enforcement is client-side for media, and the server gates signaling and payment. A modified client could bypass media cutoff. For reliable paid enforcement use a managed video service or server-controlled media relay with server-enforced session limits. Repeated free calls are not limited in this prototype.

## Before launch
This code is not a production-ready service. No live end-to-end video or payment tests have been performed. The admin 18+ flag is a manual decision, not proof of age. Add reliable age verification, consent and privacy policy, moderation and abuse response, reporting during calls, rate limits, account recovery, secure data retention and deletion, production database and deployment, payment reconciliation/refunds, anti-fraud and legally compliant payment and content policies. Do not collect identity documents in chat. No nudity or recording feature is implemented. Contact filters cannot prevent all sharing. Google/Facebook login and SMS OTP are not implemented.

## Admin
Sign in with the configured admin account, open Admin panel, review selfie, approve it, then independently verify age before selecting 18+ approval. Ban or dismiss reports after review. Test using two separate browser sessions and two approved accounts. Only one admin can create an account via environment variables; do not expose the development server publicly.

## Earning wallet prototype
Separate earning ledger: 250 earning tokens (₹5) credited once to the callee when the 300-second paid window has elapsed and the call has not been ended early. Settlement is checked on call state/end and when opening earnings. 50 earning tokens = ₹1. This is a time-based prototype, not proof of actual media participation; implement reliable server-side media and anti-fraud checks before paying. Purchased tokens cannot be withdrawn. Users can request withdrawal in multiples of 50; tokens are reserved immediately. Admin reviews /admin/withdrawals, pays externally and marks paid, or rejects and returns tokens. No UPI/bank collection or automatic payouts are implemented. Add a secure payout onboarding, verification, audit and reconciliation process before launch. No live payment or video tests performed.

## UPI payment update
- Checkout requests UPI-only display. Enable UPI in Razorpay and configure payment methods in your dashboard; verify actual availability and method restrictions in test/live setup.
- Withdrawal form now requires a UPI ID; it is stored on the request and shown to admin. Admin pays manually outside the app and marks paid only after confirmation. No automatic payout or UPI ID ownership verification. Check the recipient name in your UPI app before paying.
- No UPI PIN or OTP is collected. Protect payout details and define retention and privacy policies before launch. Existing requests may lack a UPI ID.

## Test key configuration
The provided public Razorpay Test Key ID is the default. Set RAZORPAY_KEY_SECRET in the server environment to the matching Test Key Secret. Never commit or share it. RAZORPAY_KEY_ID can override the default. No payment has been executed with these credentials.
