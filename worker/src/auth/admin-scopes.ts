/**
 * The deployer's full scope set — what the first administrator of an
 * authority holds (notme-486e8a).
 *
 * One constant because it was spelled out by hand at four grant sites
 * (first passkey user, bootstrap code, attested bootstrap, the registration
 * response) — exactly the multiple-hand-maintained-copies shape that let
 * discovery documents drift.
 *
 * It now includes sign:git and sign:attestation. Those were advertised in
 * scopes_supported, and AuthService.sign() requires one of them for its
 * git-commit and dsse formats, but nothing could ever grant them: canGrant
 * requires the grantor to HOLD a scope (ADR-008's subset rule), and no
 * administrator did. The subset rule is right; the admin set was incomplete.
 *
 * `PRIOR_ADMIN_SCOPES` is the set this replaced, used only to recognise an
 * existing deployer when migrating (SigningAuthority.migrateAdminSigningScopes).
 */
export const ADMIN_SCOPES = [
  "bridgeCert",
  "authorityManage",
  "certMint",
  "sign:git",
  "sign:attestation",
  "deployApprove",
] as const;

export const PRIOR_ADMIN_SCOPES = ["bridgeCert", "authorityManage", "certMint"] as const;

export const SIGNING_SCOPES = ["sign:git", "sign:attestation"] as const;

/**
 * Scopes the admin set gained after PRIOR_ADMIN_SCOPES, and the bead each
 * came with. migrateAdminSigningScopes gives an existing deployer each one it
 * has no row for, recorded as granted_by "migration:<bead>".
 *
 * deployApprove (notme-bdeeb5): the first deployer approves deploys, and
 * canGrant's subset rule means nobody can grant it unless an admin holds it.
 */
export const ADMIN_SCOPE_MIGRATIONS: ReadonlyArray<{ scope: string; bead: string }> = [
  { scope: "sign:git", bead: "notme-486e8a" },
  { scope: "sign:attestation", bead: "notme-486e8a" },
  { scope: "deployApprove", bead: "notme-bdeeb5" },
];

/**
 * The only scopes POST /principals/:id/grant may add to someone who has
 * already joined (notme-bdeeb5). Everything else arrives only through an
 * invite, decided when the person is let in.
 */
export const POST_JOIN_GRANTABLE = ["deployApprove"] as const;
