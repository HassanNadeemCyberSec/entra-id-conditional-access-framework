# NordGrid GmbH: Conditional Access Policy Design

| | |
|---|---|
| Organisation | NordGrid GmbH (fictional German energy-grid company, lab tenant) |
| Author | Hassan Nadeem, IAM |
| Version | 1.0 (design approved for report-only deployment) |
| Licence | Microsoft Entra ID P1 (CA001–CA004, CA006). CA005 needs P2 and is design-only |

## 1. Goal

Every sign-in to NordGrid must prove who the user is (MFA), come from where NordGrid operates (Germany), and use a protocol that can enforce those checks. Admins get stricter controls because their accounts can change everything.

## 2. Design principles

1. **Never lock out the tenant.** Every policy excludes the group `CA-Exclude-EmergencyAccess`, which holds the break-glass account `breakglass01`. The deploy script refuses to deploy a policy that does not exclude this group, or if the group is empty.
2. **Report-only first.** Every policy is deployed as *report-only*, its impact is checked in the sign-in logs, and only then is it switched on, one policy at a time.
3. **Groups and roles, never individual users.** Policies target "All users" or admin roles, so new joiners from the JML automation (Project 1) are protected from their first sign-in.
4. **Policies as code.** Each policy is a JSON file in `policies/`, reviewed in Git and deployed by `scripts/Deploy-CAPolicies.ps1`. The portal is used to verify, not to edit.
5. **Naming convention:** `CA<number>-<Who>-<Control>`, e.g. `CA002-AllUsers-RequireMFA`, so anyone can read a policy's purpose from its name.

## 3. Policy set

| ID | Policy | Who | Condition | Control | Licence |
|---|---|---|---|---|---|
| CA001 | Admins-RequireMFA | 15 admin roles | Any sign-in, any app | Require MFA | P1 |
| CA002 | AllUsers-RequireMFA | All users | Any sign-in, any app | Require MFA | P1 |
| CA003 | AllUsers-BlockLegacyAuth | All users | Legacy clients (Exchange ActiveSync, other old protocols) | Block | P1 |
| CA004 | AllUsers-BlockOutsideGermany | All users | Sign-in from any country except Germany | Block | P1 |
| CA005 | AllUsers-RiskySignIn-RequireMFA | All users | Sign-in risk medium or high | Require MFA | **P2 (design-only)** |
| CA006 | Admins-SessionLifetime | 15 admin roles | Any sign-in | Re-authenticate every 4 hours, no persistent browser session | P1 |

Excluded from all: `CA-Exclude-EmergencyAccess`.

## 4. Business justification

### CA001: Admins must use MFA
- **Risk:** An admin account with only a password is the fastest route to a full tenant compromise. One phished admin password lets an attacker create accounts, read all mail and disable security.
- **Why this control:** MFA stops password-only attacks. It is listed separately from CA002 so admin protection stays in place even if CA002 is ever relaxed or excluded for a user group.
- **User impact:** Admins approve a prompt in Microsoft Authenticator. Low.

### CA002: All users must use MFA
- **Risk:** Phishing, password spraying and reused passwords from other breaches. Microsoft reports that MFA blocks over 99% of account-compromise attacks.
- **Why this control:** It is the single most effective identity control, and cyber-insurance providers and ISO 27001 auditors expect it.
- **User impact:** Each user registers Microsoft Authenticator once, then approves prompts. Low to medium during roll-out.

### CA003: Block legacy authentication
- **Risk:** Old protocols (POP, IMAP, SMTP AUTH, Exchange ActiveSync with basic auth) send only a username and password and cannot do MFA. Attackers use them to get around CA002.
- **Why this control:** Without it, MFA can be bypassed. Microsoft has already retired basic auth in Exchange Online, so modern clients are unaffected.
- **User impact:** None for modern Outlook, Teams or browsers. Old devices or scripts must be updated.

### CA004: Block sign-ins from outside Germany
- **Risk:** NordGrid's staff and operations are all in Germany. A sign-in from anywhere else is far more likely to be an attacker using stolen credentials.
- **Why this control:** It shrinks the attack surface. As an energy-grid operator (critical infrastructure, KRITIS), NordGrid has a stronger reason than most to restrict access.
- **User impact:** Staff travelling abroad are blocked. **Exception process:** the manager requests temporary travel access, IAM adds the user to an exception group with an end date, and the access is reviewed afterwards. VPN or proxy use can make a sign-in appear to come from another country.

### CA005: Risky sign-ins must use MFA (design-only)
- **Risk:** Microsoft Entra ID Protection detects leaked credentials, impossible travel, anonymous IP addresses and unfamiliar sign-in properties.
- **Why this control:** It adds protection that adapts to each sign-in and challenges only suspicious ones.
- **Status:** Needs Entra ID P2, so it stays design-only even when P1 is available. It is written and validated; `-IncludeP2` deploys it once P2 is licensed.

### CA006: Admin session lifetime
- **Risk:** A stolen session cookie from an admin's browser gives an attacker admin access without needing the password or MFA.
- **Why this control:** Requiring sign-in again every 4 hours and preventing "stay signed in" limits how long a stolen admin session is useful.
- **User impact:** Admins sign in a few times a day. Acceptable for privileged accounts.

## 5. Roll-out plan

| Step | Action | Exit criterion |
|---|---|---|
| 1 | Deploy all policies in **report-only** | Policies visible in the portal, state *Report-only* |
| 2 | Test with the **What If** tool: a normal user, an admin, the break-glass account, a sign-in from outside Germany | Results match the design table above |
| 3 | Sign in as test users; review the **Report-only** tab in the sign-in logs | No unexpected *Failure* results |
| 4 | Turn off **Security Defaults** (it cannot run alongside Conditional Access) | Done immediately before step 5 |
| 5 | Switch policies **on** one at a time: CA003, CA001, CA006, CA002, CA004 | Each verified in the sign-in logs before the next |
| 6 | Monitor break-glass sign-ins | Any sign-in by `breakglass01` is investigated |

**Lab status:** the lab tenant has no Entra ID P1 licence (the trial could not be activated), so steps 1–6 have not been run. What was done instead: the break-glass account and exclusion group were created in the tenant, and every policy is validated offline by the deploy script (`-ValidateOnly`) and 72 automated tests that run on every push (see the README).

## 6. Risks and mitigations

| Risk | Mitigation |
|---|---|
| A policy locks out all admins | Break-glass exclusion on every policy, enforced by the deploy script |
| Users not registered for MFA get blocked | Report-only phase; users register MFA before CA002 is switched on |
| A traveller is blocked by CA004 | Documented exception process with an end date |
| A policy is changed by hand in the portal | Re-running the deploy script restores the version in Git; the Entra audit log shows who changed it |
| Break-glass account misused | Long password stored offline, MFA, used only in emergencies, every sign-in reviewed |

## 7. In a production environment I would also

- keep **two** break-glass accounts, protected by FIDO2 security keys kept in a safe
- send an **alert** whenever a break-glass account signs in (Log Analytics or Sentinel)
- require **compliant or hybrid-joined devices** for admins (needs Intune)
- use **authentication strengths** to require phishing-resistant MFA for admins
- review all policies quarterly and after every organisational change
