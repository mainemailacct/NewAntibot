# Privacy notice template for operators

This is a template for operators ("you") who run ANTIBOT in front of their own links and domains. It is not legal advice. Replace every `[PLACEHOLDER]`, delete the guidance blocks (marked **Guidance**) and have your counsel or data protection officer confirm the legal basis for your jurisdiction. Retention values below are the product defaults (`docs/privacy/dpia-notes.md` explains each) and apply unless you changed the ClickHouse TTLs.

---

## Privacy notice: link protection and traffic quality

**Controller:** [COMPANY NAME], [ADDRESS]. **Contact for privacy requests:** [PRIVACY EMAIL]. **Data protection officer (if appointed):** [DPO CONTACT].

### 1. What this notice covers
When you follow one of our short links or visit a page protected by our link service, our systems decide whether the request comes from a person or from automated software (a bot), so that we can protect the destination, our customers' campaigns and our users from fraud, scraping and abuse. This notice describes the data this involves.

### 2. What we process, why, and for how long

| Technique | What is processed | Purpose | Retention |
|---|---|---|---|
| **Request check** | Pseudonymous address hash (a keyed hash of your IP address; we do not store the address itself in analytics), country, network type (for example mobile, residential, data centre), browser and device family, a hash of the user agent, a technical fingerprint of the connection (TLS/HTTP characteristics) | Detect automated traffic and decide to forward, challenge or block | Event log 90 days; hashes only |
| **Browser check (sensor)** | A short script collects technical browser properties (for example screen size, graphics and font capabilities, timing, automation markers) and sends them once to us; a hash of the combined result (device hash) is kept | Distinguish real browsers from automated ones | 90 days (device hash in the event log), see device cookie below |
| **Behaviour signals (beacon)** | Aggregated interaction timing on the landing page (for example whether there was pointer or keyboard activity, scroll and focus timing); no keystroke content, no text typed, no screenshots | Detect scripted click traffic | 90 days, stored as numeric features |
| **Device cookie** (`__ab_id`) | A random identifier signed by us (no personal data); valid for 1 year | Recognise the same browser across visits so one bot is not mistaken for many people, and one person is not mistaken for a bot | Until it expires or you delete it |
| **Clearance cookie** (`__ab_clr`) | A signed proof that you passed a check, bound to your address hash and device; valid for 30 minutes | Avoid repeating the check | 30 minutes |
| **Device key** | When your browser supports it, a non-exportable key pair held by the browser; we keep a hash identifier of the public key | Detect scripted replay of recorded sessions | 90 days |
| **Click identifier** (`cid`) | A random request identifier signed by us, appended to the destination address or sent to our pixel | Let the operator attribute a conversion (purchase, sign-up) to a click and separate human from automated conversions | 7 days in the lookup store; 365 days with the conversion record |
| **Conversions** | Click id, conversion id, value and currency that the destination reports to us (pixel or server postback) | Measure campaign quality and detect fraudulent conversions | 365 days |
| **Login risk** (only for [OPERATOR] account holders signing in to the dashboard) | Pseudonymous account and address hashes, device identifier, outcome of the attempt, password fingerprint hash (never the password) | Detect credential stuffing and account takeover | 90 days |
| **Shared protection signals (pooling)** | **Only if we have enabled "contribute":** a keyed hash of an address or device that was confirmed automated, and an anonymous organisation tag | Warn other participating organisations about confirmed automated clients | 7 days |

We do not use these techniques to identify you by name, to build advertising profiles, or to sell data. We do not store raw IP addresses in analytics; short-lived technical state (for example rate counters and blocks) is keyed by the address hash and expires within 7 days.

> **Guidance (delete before publishing).** *Legal basis.* In the EU/UK, security and fraud prevention is commonly justified as a legitimate interest (GDPR Art. 6(1)(f)); document your balancing test, keep data minimal and offer an objection route. The cookie and the script read or store information on the visitor's device: under ePrivacy Art. 5(3) a strictly necessary exemption may apply to security, but regulators differ on fingerprinting and behaviour signals; if you cannot rely on the exemption, obtain consent before the browser check or run the product in a mode without the sensor for visitors who decline. *Login risk* concerns your own account holders: this is part of your security of processing (Art. 32). *Pooling* is an additional disclosure to other controllers: it is **off by default**; enable "contribute" only after you have a documented basis and have listed the participating network in your records. Outside the EU, replace this paragraph with the local regime (for example CCPA/CPRA notice at collection, LGPD, nFADP).

### 3. Who receives the data
- Our service providers who host the platform ([HOSTING PROVIDER], [CDN IF ANY]).
- The destination website you were forwarded to receives your normal browser request and, if the link owner configured it, the click identifier.
- If pooling "contribute" is enabled: other organisations in the same platform receive only an anonymous match count (never your hash or address).
- If we use an external CAPTCHA provider ([CLOUDFLARE TURNSTILE / HCAPTCHA / GOOGLE RECAPTCHA, delete what does not apply]) on some links: that provider receives your IP address, browser data and its own cookies when the check is shown, and acts under its own terms. Our server only sends it the check result token and our secret key for verification, never your IP address. State the provider's identity, purpose, legal basis (and consent where required) and transfer mechanism here.
- Authorities, if the law requires.

### 4. International transfers
[STATE REGIONS OF HOSTING AND ANY TRANSFER MECHANISM, for example standard contractual clauses.]

### 5. Your rights
Depending on your location you can ask us to give you access to, correct, delete or restrict the use of your data, to object to processing based on legitimate interest, and to receive a copy. Because we store only keyed hashes, we may need your IP address, in the form it had on the date in question, to find your records: send it with your request to [PRIVACY EMAIL]. We delete all event, conversion and login-risk records linked to that address hash from our analytics and clear the related protection state. You may also complain to your data protection authority: [AUTHORITY].

### 6. How to avoid the checks
Automated traffic is treated differently from people: if you are a person and are wrongly challenged, complete the check or contact [SUPPORT EMAIL]. You can clear the device cookie at any time in your browser settings (the next visit gets a new random identifier).

### 7. Changes
We will publish changes on this page. Last updated: [DATE].

---

## Operator checklist (not part of the published notice)

1. Decide the legal basis and the consent flow per region; record the balancing test.
2. Set retention: defaults are in the ClickHouse TTLs (`decision_events` 90 d, `conversions` 365 d, `login_risk_events` 90 d, rollups 400 d) and Redis TTLs (hot state at most 7 d). Shorten them if you can.
3. Keep pooling at `consume` unless the notice and records cover `contribute` (`PATCH /org` field `pooling`; the change is audit-logged).
4. Wire the erasure endpoint (`POST /v1/privacy/delete`, admin) into your request process; it takes an IP address or its hash and deletes decision events, conversions, login risk events, labels and shared-address flag state for your organisation.
5. List the sub-processors and the regions above; sign data-processing terms with your hosting provider.
6. External CAPTCHA (`PATCH /org` field `captcha`, owner/admin, audit-logged as `org.captcha_change`): enable it only after naming the provider in the notice and checking whether consent is needed (the provider sets its own cookies and sees the visitor's IP). Without a provider, the built-in proof of work and puzzle send nothing to third parties.
7. Update the notice when you enable a new technique (new signal layers are listed in `docs/architecture.md`).
