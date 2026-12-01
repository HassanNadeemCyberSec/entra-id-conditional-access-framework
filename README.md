# Entra ID Conditional Access Framework (Policy as Code)

A Conditional Access baseline for **NordGrid GmbH**, a fictional German energy-grid company, in my Microsoft Entra ID lab tenant. Each policy has a written business reason, lives in Git as JSON, and is deployed by a PowerShell script that refuses anything that could lock the tenant out.

**Status:** design and code complete; deployment pending the Entra ID P1 trial activation.

## Policies

| ID | Policy | Control | Licence |
|---|---|---|---|
| CA001 | Admins-RequireMFA | Admins must use MFA | P1 |
| CA002 | AllUsers-RequireMFA | Everyone must use MFA | P1 |
| CA003 | AllUsers-BlockLegacyAuth | Block protocols that cannot do MFA | P1 |
| CA004 | AllUsers-BlockOutsideGermany | Block sign-ins from outside Germany | P1 |
| CA005 | AllUsers-RiskySignIn-RequireMFA | MFA for medium/high-risk sign-ins | P2 (design-only) |
| CA006 | Admins-SessionLifetime | Admins re-authenticate every 4 h, no persistent session | P1 |

Every policy excludes the break-glass group `CA-Exclude-EmergencyAccess`.

The full design, with the risk, reason and user impact of each policy, the roll-out plan and the risks: **[docs/policy-design.md](docs/policy-design.md)**

## Safety built into the deploy script

- **Validation before any change:** every policy must exclude the break-glass group and carry a business justification, or the whole deployment is refused.
- **Break-glass check:** the deployment stops if the break-glass group is missing or empty.
- **Report-only by default:** policies are deployed in report-only mode; `-State On` asks for confirmation per policy.
- **Dry run:** `-WhatIf` shows every create or update without making it.
- **Idempotent:** existing policies are updated by name, so re-running restores the version in Git.
- **Audit log:** every action is written to `logs/`.

## Repository layout

```
policies/            One JSON file per policy (Graph API format + _meta with licence and justification)
config/settings.json Break-glass group name, allowed countries (DE)
scripts/Deploy-CAPolicies.ps1
docs/policy-design.md
screenshots/         Evidence
```

## Usage

```powershell
# Offline check of all policy files (no sign-in)
.\scripts\Deploy-CAPolicies.ps1 -ValidateOnly

# Preview against the tenant
.\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id> -WhatIf

# Deploy all P1 policies as report-only
.\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id>

# Enforce one policy after checking the report-only results
.\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id> -Policy CA003 -State On
```

Requires the `Microsoft.Graph.Authentication` module and an account with the Conditional Access Administrator (or Global Administrator) role. Graph permissions: `Policy.ReadWrite.ConditionalAccess`, `Policy.Read.All`, `Group.Read.All`.

## Related

- Project 1: [Entra ID Joiner-Mover-Leaver automation](https://github.com/HassanNadeemCyberSec/entra-id-jml-automation), which creates the NordGrid users these policies protect.
