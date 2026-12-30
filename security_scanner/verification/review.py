"""Python review scope for the four largest OWASP Top 10:2025 category lists.

Review instructions supplement scanner candidates and control tests. They never
supply execution credit. Use synthetic records, inert text and recorded decisions.
"""

from ..models.owasp import category_label
from ..models.owasp2025_cwes import CWE_GROUPS, CWE_MODES
from .checks import CHECKS

# In a mixed deployment route these checks to the component's own reviewer.
_OUTSIDE = {
    103: "Review the Java Struts validate method against the form specification.",
    104: "Verify validation inheritance in the Java Struts form model.",
    564: "Inspect parameter binding in the Hibernate component.",
    382: "Review JVM exit usage against the Java EE container lifecycle.",
}

_REVIEW = {
    # A01. For each role compare one allowed and one denied decision.
    22: "Check resolved paths against the designated root for every file operation.",
    23: "Verify relative input resolves within its assigned root after normalization.",
    36: "Check absolute file references against the platform's allowed roots.",
    59: "Confirm link targets and parent directories stay within the trusted boundary.",
    61: "Compare final POSIX file identity and access policy after symbolic link resolution.",
    65: "Compare NTFS file identities and ACLs across approved hard-link aliases.",
    200: "Compare public response metadata with the disclosure policy for that audience.",
    201: "Compare serialized fields with recipient permissions, including nested fields.",
    219: "Compare private storage paths with every configured public content root.",
    276: "Compare effective permissions on newly created resources with service defaults.",
    281: "Compare inherited ACLs and effective grants before and after a resource copy.",
    282: "After a fixture ownership transfer verify the owner record and old and new grants.",
    283: "Verify the trusted owner record is checked before each owner-only decision.",
    284: "Trace each protected asset to a default-deny check at its trust boundary.",
    285: "Compare every route and service operation against the approved authorization matrix.",
    352: "Check the framework test client's recorded token and origin validation decisions.",
    359: "Compare personal fields, including derived values, with recipient-specific policy.",
    377: "Check exclusive creation and permissions in the private temporary workspace.",
    379: "Inspect the effective temp directory owner, ACL and sharing policy.",
    402: "Check the receiver's resource inventory for unapproved inherited handles.",
    424: "Compare service decisions across equivalent entry points for the same identity.",
    425: "Check that every protected view enforces its policy independently of navigation.",
    441: "Compare the originating user's rights with the service's effective delegated rights.",
    497: "Compare exposed diagnostics with the approved environment metadata list.",
    538: "Check published fixture files for private markers before distribution.",
    540: "Check distributed source bundles for restricted synthetic business markers.",
    548: "Verify that configured file listings expose only approved public names.",
    552: "Check the file-serving inventory against intended audiences and response policy.",
    566: "Verify row ownership constraints in a recorded primary-key lookup.",
    601: "Compare normalized redirect destinations with the approved destination list.",
    615: "Inspect shipped comment text for restricted synthetic data.",
    639: "Compare same-role subjects with distinct object ownership in a fixture.",
    668: "Check per-tenant read and write effects, including background jobs.",
    732: "Review effective rights on critical files for service and unrelated identities.",
    749: "Compare published RPC methods with the approved interface and role list.",
    862: "Verify that protected operations require explicit authorization at the service layer.",
    863: "Compare allowed and denied actions across roles and resource states.",
    918: "Check destination policy and redirect decisions using a stub transport.",
    922: "Verify permissions, retention and protection of stored private fixture records.",
    1275: "Compare each cookie's SameSite policy with its documented cross-site use.",
    # A05. Compare the intended structure to a captured representation without evaluation.
    20: "Check declared types, ranges and cross-field constraints at the service boundary.",
    74: "Identify each interpreter boundary and verify data remains separate from instructions.",
    76: "Check that equivalent encodings are normalized consistently before validation.",
    77: "Review command construction against the approved operation and argument schema.",
    78: "Inspect a test double's recorded executable and argument vector without launching it.",
    79: "Review every stored and reflected rendering context, including client-side updates.",
    80: "Check that plain text remains text in a parsed inert HTML fragment.",
    83: "Check quoted attribute encoding and separately verify URL and event contexts.",
    86: "Compare generated element identifiers with the approved identifier grammar.",
    88: "Compare argument count, order and values with the intended fixed vector.",
    89: "Verify database driver calls keep values separate from the query template.",
    90: "Review directory filter and distinguished-name encoders separately.",
    91: "Compare the parsed structure of a generated fixture document with its XML schema.",
    93: "Inspect line-oriented output for unintended extra records using an inert fixture.",
    94: "Verify that runtime code originates only from approved source artifacts.",
    95: "Review expression evaluation boundaries and confirm input stays data.",
    96: "Compare generated source artifacts with approved templates before compilation.",
    97: "Check the serving configuration for include processing on user content.",
    98: "Compare PHP include records with trusted paths and verify the source of selection.",
    493: "Confirm designated public JVM instance fields cannot be reassigned. Inspect referenced mutable objects separately.",
    500: "Confirm public JVM static fields are final and separately review mutable shared contents.",
    99: "Compare external resource keys with permitted internal identifiers.",
    112: "Check XML schema enforcement and rejection of an incomplete fixture record.",
    113: "Verify field validation and the final header count on a local response object.",
    114: "Check the declared process executable, environment and search path against policy.",
    115: "Compare producer and consumer interpretations of the same serialized fixture.",
    116: "Review each output component against the encoding required by its consumer.",
    129: "Check zero, last, negative and exclusive upper index decisions.",
    159: "Check that invalid delimiters produce the documented safe validation error.",
    470: "Compare selectable classes with the approved dispatch table.",
    610: "Check externally selected references against the authorized resource domain.",
    643: "Verify XPath variables are supplied independently of the expression template.",
    644: "Check response metadata for the intended content type and encoding context.",
    917: "Trace expression templates to trusted sources and verify separate value binding.",
    # A06. Verify the assumptions in the product's design and state model.
    73: "Compare storage names with the server-managed resource namespace.",
    183: "Diff the deployed allowlist against the documented approved values.",
    256: "Review credential representations and authorized storage locations without values.",
    266: "Compare assigned permissions at provisioning with the minimum role grants.",
    269: "Check grants are removed after temporary duties and on account closure.",
    286: "Reconcile lifecycle records with active accounts and assigned roles.",
    311: "Trace classified data to approved transport and storage protections.",
    312: "Review persistence, caches and backups for cleartext synthetic markers.",
    313: "Check file exports and temporary outputs against the disk protection policy.",
    316: "Review sensitive object lifetime, diagnostic dumps and memory handling limits.",
    362: "Reconcile concurrent fixture commitments with initial capacity and transaction logs.",
    419: "Check the primary communication channel against its documented trust boundary.",
    434: "Verify content inspection, quotas, storage isolation and download handling.",
    436: "Compare each layer's interpretation of canonical fixture records.",
    444: "Review proxy and server framing policies for consistent handling of ambiguity.",
    451: "Compare the confirmation display with the final server-side action record.",
    454: "Trace initial trusted values to the controlled configuration source.",
    472: "Verify that authoritative transaction values are recomputed by the server.",
    501: "Inspect trust labels when records move between user and service domains.",
    522: "Trace credential handling through storage, transit, recovery and logging.",
    525: "Inspect final cache directives on all sensitive responses including error pages.",
    539: "Check persistent cookie contents and lifetimes against sensitivity policy.",
    598: "Review URL construction and redirects for private query values and nested URLs.",
    602: "Compare client validation with independent service-side enforcement.",
    628: "Compare actual call arguments against the documented function signature and units.",
    642: "Verify critical state is derived from authorized server records.",
    646: "Compare the file's independently measured type with its declared extension.",
    653: "Check data and process boundaries against the isolation diagram.",
    656: "Verify protections still apply when implementation details are public.",
    657: "Trace each documented design invariant to a test and accountable owner.",
    676: "Inventory sensitive APIs and confirm the approved wrappers and preconditions.",
    693: "Verify the intended protection at the final response or enforcement point.",
    799: "Check per-subject and global limits for one documented duration and reset.",
    807: "Trace each security decision input to an authoritative source.",
    841: "Compare committed steps, subject identity and rollback with the workflow model.",
    1021: "Check frame-ancestor policy on every document against trusted embedding origins.",
    1022: "Review new-window links for isolation of the originating browsing context.",
    1125: "Compare enabled routes and components with the deployment inventory.",
    # A07. Use disposable identities and metadata only, never authentication material.
    258: "Check whether empty initial passwords are rejected by the configuration loader.",
    259: "Verify password sources use managed references throughout the deployment.",
    287: "Map all identity entry points to documented proof requirements.",
    288: "Compare assurance requirements across all alternative sign-in channels.",
    289: "Verify alternate account names resolve consistently to the same canonical identity.",
    290: "Trace asserted identity to a trusted verifier and its authenticated channel.",
    291: "Verify network address is context only and never the sole identity proof.",
    293: "Verify that a referring page is never accepted as identity proof.",
    294: "Check a single-use challenge's successful consumption count and expiry record.",
    295: "Check certificate-chain policy and failure handling in an isolated validator.",
    297: "Review host binding decisions against the configured service identity.",
    298: "Compare certificate validity periods with the validator's trusted clock.",
    299: "Check revocation status handling against the approved trust policy.",
    300: "Check channel confidentiality and the identity of both intended endpoints.",
    302: "Verify identity state is bound to server-trusted records.",
    303: "Compare authentication state transitions with the approved provider protocol.",
    304: "Check all mandatory authentication steps precede session creation.",
    305: "Review dependency failures and confirm no identity is issued without proof.",
    306: "Compare the critical function inventory with enforced authentication decisions.",
    307: "Check throttle start, expiry and reset using recorded synthetic counter states.",
    308: "Verify independent factor classes including fallback and recovery paths.",
    309: "Check allowed primary mechanisms against the documented assurance level.",
    346: "Compare accepted origins and channel bindings with the approved issuer list.",
    350: "Check that reverse DNS alone cannot establish caller identity.",
    384: "Verify post-login generation change and invalidation of the prior session.",
    521: "Check effective minimum length, long inputs and approved password policy.",
    613: "Check inactivity, absolute lifetime and logout decisions with a fixture clock.",
    620: "Verify normal password changes require current proof and a new value.",
    640: "Check identity proof, factor retention and reset expiry in recovery records.",
    798: "Review credential origins and ensure packaged examples use inert placeholders.",
    940: "Verify message source identity and channel binding before accepting a decision.",
    941: "Compare destination identity and intended audience with the channel policy.",
    1390: "Compare effective authentication assurance with risk policy for each operation.",
    1391: "Verify weak credential rejection at enrollment, change and recovery.",
    1392: "Reconcile enabled accounts with the vendor default account inventory.",
    1393: "Verify obligatory replacement of default passwords before activation.",
}


def review_plan(category: str | None = None) -> list[dict]:
    """Return 2025 review tasks. Scope describes library support, never compliance."""
    groups = {f"A{n:02}": n for n in (1, 5, 6, 7)}
    if category is not None and category not in groups:
        raise ValueError("Choose A01, A05, A06 or A07")
    checks = {c.cwe: c for c in CHECKS}
    rows = []
    for code, number in groups.items():
        if category is not None and category != code:
            continue
        for cwe in CWE_GROUPS[number]:
            check = checks.get(cwe)
            modes = CWE_MODES.get(cwe, ())
            scope = (
                "partial"
                if modes or check
                else "outside-python"
                if cwe in _OUTSIDE
                else "manual"
            )
            rows.append(
                {
                    "category": category_label("2025", number),
                    "cwe": f"CWE-{cwe}",
                    "scope": scope,
                    "scanner_modes": list(modes),
                    "control": check.key if check else None,
                    "asvs": check.reference if check else None,
                    "review": _OUTSIDE[cwe] if cwe in _OUTSIDE else _REVIEW[cwe],
                }
            )
    return rows
