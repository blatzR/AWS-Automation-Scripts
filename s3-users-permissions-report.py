#!/usr/bin/env python3
"""
For a given list of S3 buckets, finds the roles that grant access to them,
then resolves each role's trust policy down to actual, individually
confirmed users - not just "manual review needed" categories.

The resolution logic per role:
  1. Direct user ARN in the trust policy -> that user, directly. Still
     cross-checked against the user's OWN permissions (the two-key system:
     a trust policy naming a user means nothing if that user's own IAM
     policies don't also grant them sts:AssumeRole on this role).
  2. Account-root ARN (":root") in the trust policy -> this means "any
     principal in that account with a matching sts:AssumeRole permission."
       - If that account IS this profile's own account, this script
         enumerates every user in the account and tests each one's own
         permissions against this role - only users who are ACTUALLY
         confirmed get a row; everyone else is silently excluded.
       - If it's a different account, we have no way to inspect that
         account's users from here, so it's reported as "external,
         cannot verify" instead of being resolved.
  3. Wildcard ("*") or another role's ARN -> reported as-is; there's no
     further resolution possible (anyone, or a role chain).

Each confirmed user row includes which of their own policies grants the
matching sts:AssumeRole permission, and a rough S3 access level (Read /
Write / Full Access / etc) derived from the role's own S3 policy actions,
so the sheet shows not just "who can get in" but "what they could do."

Separately from all of the above - which only ever finds access gained by
ASSUMING a role - this also checks for the much simpler case: a user who
has DIRECT access to the bucket through their own inline policy, an
attached managed policy, or a policy inherited from a group, with no role
involved at all (e.g. AmazonS3FullAccess attached straight to their user).

Sheets produced:
  - "User Assignments"          : every confirmed user <-> role mapping.
  - "Account & Wildcard Trusts" : wildcard, external-account-root, and
                                   role-chain trusts that couldn't be
                                   resolved to a specific confirmed user.
  - "Direct User Access"        : users with direct (no-role) bucket
                                   access via their own or a group's policy.
  - "Summary"                   : counts, computed with live formulas.

Usage: python3 role_user_assume_mapping.py [--verbose] bucket-one bucket-two [output.xlsx]
Uses the "yt-prod" AWS CLI profile.

Pass --verbose to print a step-by-step trace of every function as it runs.

Optimization notes (output is unchanged from the previous version):
  - Uses boto3 directly instead of shelling out to the "aws" CLI via
    subprocess for every call - one authenticated session is reused for
    the whole run instead of spawning a new process per API call.
  - When an account-root trust needs resolving against every user, this
    now does ONE bulk get_account_authorization_details call (Filter=
    User, Group, LocalManagedPolicy, AWSManagedPolicy) instead of
    enumerating usernames and then making several separate calls PER
    user - which is the more expensive path once you already know
    you need everyone's policies anyway.
"""
import json, sys, fnmatch, urllib.parse

import boto3

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

PROFILE = "yt-prod"
VERBOSE = False

# One boto3 session/clients, reused for every call in the run instead of
# spawning a new "aws" subprocess (and re-resolving credentials) each time.
_session = None
_iam_client = None
_sts_client = None

# Per-run caches so repeated roles/users don't trigger repeat API calls.
_own_account_id_cache = None
_user_policy_docs_cache = {}
_bulk_user_policy_index_cache = None


def log(message):
    """Print a trace message only when --verbose was passed on the command
    line. Every per-function progress print in this script goes through
    here instead of a bare print(), so the trace can be switched off
    without touching each call site."""
    if VERBOSE:
        print(message)


def iam():
    """Return a shared boto3 IAM client, created once per run."""
    global _session, _iam_client
    if _iam_client is None:
        if _session is None:
            _session = boto3.Session(profile_name=PROFILE)
        _iam_client = _session.client("iam")
    return _iam_client


def sts():
    """Return a shared boto3 STS client, created once per run."""
    global _session, _sts_client
    if _sts_client is None:
        if _session is None:
            _session = boto3.Session(profile_name=PROFILE)
        _sts_client = _session.client("sts")
    return _sts_client


def paginate(client, operation, result_key, **kwargs):
    """Run a paginated boto3 IAM call and flatten result_key across every
    page - the boto3 equivalent of the AWS CLI's automatic pagination, so
    accounts with more than one page of users/policies/etc still get
    complete results."""
    results = []
    paginator = client.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        results.extend(page.get(result_key, []))
    return results


FONT_NAME = "Arial"
HEADER_FILL = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
HEADER_FONT = Font(name=FONT_NAME, bold=True, color="FFFFFF")
BODY_FONT = Font(name=FONT_NAME)
GREEN_FONT = Font(name=FONT_NAME, color="006100")
RED_FONT = Font(name=FONT_NAME, color="9C0006")
WILDCARD_FILL = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")
ROOT_FILL = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")


def decode_doc(doc):
    """IAM returns policy documents as URL-encoded JSON strings in some API
    responses. If we were handed a string, percent-decode and parse it; if
    it's already a dict, pass it through unchanged."""
    log(f"[decode_doc] decoding policy document (type={type(doc).__name__})")
    if isinstance(doc, str):
        doc = json.loads(urllib.parse.unquote(doc))
    return doc


def normalize(x):
    """IAM policy JSON allows a single object OR a list wherever multiple
    are possible. Always returns a list, so calling code can loop without
    checking types."""
    log(f"[normalize] normalizing value of type {type(x).__name__}")
    return [x] if isinstance(x, dict) else x


def action_allows_assume(actions):
    """True if this policy statement's Action(s) would cover sts:AssumeRole -
    literally, via sts:*, or via the full "*" wildcard."""
    log(f"[action_allows_assume] checking actions: {actions}")
    actions = [actions] if isinstance(actions, str) else actions
    return any(a == "*" or a.lower() == "sts:*" or a.lower().startswith("sts:assumerole")
               for a in actions)


def build_policy_index(data):
    """Build a lookup: managed policy ARN -> (policy name, active document),
    from a get-account-authorization-details response. Only the default
    (currently in-effect) version of each policy is kept."""
    log(f"[build_policy_index] indexing {len(data.get('Policies', []))} managed policies")
    return {p["Arn"]: (p["PolicyName"], v["Document"])
            for p in data.get("Policies", [])
            for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")}


def match_role_policy(doc, buckets):
    """Scan one policy document for Allow + S3 statements whose Resource
    covers any of the given buckets. Returns (matched_bucket_names,
    matched_s3_actions) so a role's inclusion and its access level can be
    determined in one pass instead of scanning the same document twice."""
    log(f"[match_role_policy] checking policy document against {len(buckets)} bucket(s): {buckets}")
    doc = decode_doc(doc)
    matched_buckets, matched_actions = set(), set()
    for stmt in normalize(doc.get("Statement", [])):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        s3_actions = [a for a in actions if a == "*" or a.lower().startswith("s3:")]
        if not s3_actions:
            continue
        resources = stmt.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        stmt_matched = set()
        for r in resources:
            for b in buckets:
                barn, oarn = f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"
                if fnmatch.fnmatchcase(barn, r) or fnmatch.fnmatchcase(oarn, r):
                    stmt_matched.add(b)
        if stmt_matched:
            matched_buckets |= stmt_matched
            matched_actions |= set(s3_actions)
    return matched_buckets, matched_actions


def classify_s3_access_level(actions):
    """Turn a set of raw S3 action strings into a rough, human-readable
    access level - the "what could they actually do" detail. This is a
    heuristic based on the action verb, not an authoritative AWS category."""
    if not actions:
        return "Unknown"
    levels = set()
    for a in actions:
        al = a.lower()
        if al in ("s3:*", "*"):
            return "Full Access"
        verb = al.split(":")[-1]
        if verb.startswith(("get", "list", "head", "describe")):
            levels.add("Read")
        elif verb.startswith(("put", "delete", "copy", "restore", "replicate", "create", "abort")):
            levels.add("Write")
        elif any(k in verb for k in ("policy", "acl", "publicaccessblock", "cors",
                                      "encryption", "lifecycle", "versioning",
                                      "logging", "tagging", "ownershipcontrols")):
            levels.add("Permissions/Config")
        else:
            levels.add("Other")
    return ", ".join(sorted(levels))


def get_bucket_related_roles(buckets):
    """STEP 1: find only the roles that matter. Pulls role + managed-policy
    data only (not users/groups), then keeps roles whose own policies grant
    access to one of the given buckets. Returns a list of
    (role_detail_dict, matched_bucket_set, matched_action_set) - only for
    roles that actually matched, so every later step touches only this
    small, relevant set instead of every role in the account."""
    log(f"[get_bucket_related_roles] STEP 1: finding roles related to buckets {buckets}")
    try:
        # get_account_authorization_details returns RoleDetailList AND
        # Policies together on the same response pages - walk the
        # paginator once and collect both, rather than paginating twice
        # (which would double the number of API calls for no reason).
        role_detail_list, policies = [], []
        paginator = iam().get_paginator("get_account_authorization_details")
        for page in paginator.paginate(Filter=["Role", "LocalManagedPolicy", "AWSManagedPolicy"]):
            role_detail_list.extend(page.get("RoleDetailList", []))
            policies.extend(page.get("Policies", []))
    except Exception as e:
        print(f"[get_bucket_related_roles] error fetching role data: {e}")
        return []

    data = {"RoleDetailList": role_detail_list, "Policies": policies}
    policy_docs = build_policy_index(data)
    log(f"[get_bucket_related_roles] scanning {len(data.get('RoleDetailList', []))} role(s)")
    results = []
    for role in data.get("RoleDetailList", []):
        log(f"[get_bucket_related_roles]   checking role: {role['RoleName']}")
        docs = [pol["PolicyDocument"] for pol in role.get("RolePolicyList", [])]
        for att in role.get("AttachedManagedPolicies", []):
            arn = att["PolicyArn"]
            if arn in policy_docs:
                docs.append(policy_docs[arn][1])

        matched_buckets, matched_actions = set(), set()
        for doc in docs:
            b, a = match_role_policy(doc, buckets)
            matched_buckets |= b
            matched_actions |= a

        if matched_buckets:
            log(f"[get_bucket_related_roles]   -> MATCH: {role['RoleName']} grants "
                f"{matched_actions} on {matched_buckets}")
            results.append((role, matched_buckets, matched_actions))
    log(f"[get_bucket_related_roles] STEP 1 complete: {len(results)} related role(s) found")
    return results


def get_own_account_id():
    """The AWS account ID behind the current profile's credentials - used
    to tell an account-root trust statement referring to OUR account
    (resolvable, by enumerating our own users) apart from one referring to
    some other account (not resolvable from here). Cached per run since
    it never changes mid-script."""
    global _own_account_id_cache
    if _own_account_id_cache is None:
        log("[get_own_account_id] resolving current account ID via sts get-caller-identity")
        try:
            ident = sts().get_caller_identity()
            _own_account_id_cache = ident.get("Account", "")
        except Exception as e:
            log(f"[get_own_account_id] error: {e}")
            _own_account_id_cache = ""
    return _own_account_id_cache


def get_managed_policy_document(policy_arn):
    """Targeted fetch of a single managed policy's active document -
    used for the direct-user trust path, where only one or two specific
    policies need resolving rather than every policy in the account."""
    log(f"[get_managed_policy_document] resolving document for {policy_arn}")
    try:
        meta = iam().get_policy(PolicyArn=policy_arn)
        version_id = meta["Policy"]["DefaultVersionId"]
        ver = iam().get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
        return ver["PolicyVersion"]["Document"]
    except Exception as e:
        log(f"[get_managed_policy_document] error for {policy_arn}: {e}")
        return None


def get_user_policy_docs(username):
    """Targeted fetch of everything that could grant this ONE user
    permissions: own inline policies, own attached managed policies, and
    the same two categories inherited from every group they belong to.
    Used for the direct-user trust path, where we only need to check one
    specific, already-named user - not every user in the account (that
    case is handled by get_bulk_user_policy_index() instead).

    Returns a list of (source_label, document) tuples so a later match can
    report exactly which policy granted the permission. Cached per
    username since the same user can be checked against multiple roles."""
    if username in _user_policy_docs_cache:
        log(f"[get_user_policy_docs] cache hit for '{username}'")
        return _user_policy_docs_cache[username]

    log(f"[get_user_policy_docs] STEP: targeted lookup of policies for user '{username}'")
    docs = []
    client = iam()
    try:
        for pname in paginate(client, "list_user_policies", "PolicyNames", UserName=username):
            pd = client.get_user_policy(UserName=username, PolicyName=pname)
            docs.append((f"inline:{pname}", pd.get("PolicyDocument")))

        for att in paginate(client, "list_attached_user_policies", "AttachedPolicies", UserName=username):
            doc = get_managed_policy_document(att["PolicyArn"])
            if doc:
                docs.append((f"managed:{att['PolicyName']}", doc))

        for g in paginate(client, "list_groups_for_user", "Groups", UserName=username):
            gname = g["GroupName"]
            for pname in paginate(client, "list_group_policies", "PolicyNames", GroupName=gname):
                pd = client.get_group_policy(GroupName=gname, PolicyName=pname)
                docs.append((f"group:{gname}/inline:{pname}", pd.get("PolicyDocument")))
            for att in paginate(client, "list_attached_group_policies", "AttachedPolicies", GroupName=gname):
                doc = get_managed_policy_document(att["PolicyArn"])
                if doc:
                    docs.append((f"group:{gname}/managed:{att['PolicyName']}", doc))
    except Exception as e:
        log(f"[get_user_policy_docs] error for '{username}': {e}")

    log(f"[get_user_policy_docs] collected {len(docs)} policy document(s) for '{username}'")
    _user_policy_docs_cache[username] = docs
    return docs


def get_bulk_user_policy_index():
    """Resolve account-root trust the cheap way: ONE bulk
    get_account_authorization_details call (Filter=User, Group,
    LocalManagedPolicy, AWSManagedPolicy) that returns every user, every
    group, and every managed policy document in a single request - versus
    enumerating usernames and then making several separate targeted calls
    PER user (list_user_policies, list_attached_user_policies,
    list_groups_for_user, plus more per group). Once we already know we
    need everyone's policies, this bulk approach does far fewer round
    trips than the per-user path used for the direct-user case.

    Returns {username: [(source_label, document), ...]}, in the exact
    same shape get_user_policy_docs() returns for a single user, and
    warms _user_policy_docs_cache for each user along the way so a later
    direct-user lookup for the same person doesn't refetch anything.
    Cached for the whole run since the underlying IAM data doesn't change
    mid-script.
    """
    global _bulk_user_policy_index_cache
    if _bulk_user_policy_index_cache is not None:
        log("[get_bulk_user_policy_index] cache hit")
        return _bulk_user_policy_index_cache

    log("[get_bulk_user_policy_index] STEP: bulk-fetching all users' policies "
        "for account-root resolution (one call instead of one-per-user)")
    try:
        user_detail_list, group_detail_list, policies = [], [], []
        paginator = iam().get_paginator("get_account_authorization_details")
        for page in paginator.paginate(Filter=["User", "Group", "LocalManagedPolicy", "AWSManagedPolicy"]):
            user_detail_list.extend(page.get("UserDetailList", []))
            group_detail_list.extend(page.get("GroupDetailList", []))
            policies.extend(page.get("Policies", []))
    except Exception as e:
        log(f"[get_bulk_user_policy_index] error: {e}")
        _bulk_user_policy_index_cache = {}
        return _bulk_user_policy_index_cache

    policy_docs = build_policy_index({"Policies": policies})
    groups_by_name = {g["GroupName"]: g for g in group_detail_list}

    index = {}
    for user in user_detail_list:
        uname = user["UserName"]
        docs = []
        for pol in user.get("UserPolicyList", []):
            docs.append((f"inline:{pol['PolicyName']}", pol["PolicyDocument"]))
        for att in user.get("AttachedManagedPolicies", []):
            arn = att["PolicyArn"]
            if arn in policy_docs:
                docs.append((f"managed:{att['PolicyName']}", policy_docs[arn][1]))
        for gname in user.get("GroupList", []):
            group = groups_by_name.get(gname)
            if not group:
                continue
            for pol in group.get("GroupPolicyList", []):
                docs.append((f"group:{gname}/inline:{pol['PolicyName']}", pol["PolicyDocument"]))
            for att in group.get("AttachedManagedPolicies", []):
                arn = att["PolicyArn"]
                if arn in policy_docs:
                    docs.append((f"group:{gname}/managed:{att['PolicyName']}", policy_docs[arn][1]))
        index[uname] = docs
        # Warm the per-user cache too, so a direct-user check elsewhere in
        # the same run (if any) reuses this instead of refetching.
        _user_policy_docs_cache[uname] = docs

    log(f"[get_bulk_user_policy_index] indexed {len(index)} user(s) in one bulk fetch")
    _bulk_user_policy_index_cache = index
    return index


def find_direct_user_access(buckets):
    """STEP 3, independent of any role: find users who have DIRECT S3
    access to the given buckets through their own inline policy, an
    attached managed policy, or a policy inherited from a group. This is
    a completely separate access path from everything else in this
    script - a user with e.g. AmazonS3FullAccess attached straight to
    their account, or an inline policy naming the bucket, gets access
    without ever assuming a role, and previously wasn't reported anywhere.

    Reuses two pieces already built for the role-analysis path instead of
    adding new API calls or new matching logic:
      - get_bulk_user_policy_index(): the same bulk fetch used to resolve
        account-root trust, already returns every user's resolved
        policies in one call - if this ran already for a root-trust role,
        this is a cache hit and costs nothing extra.
      - match_role_policy(): despite the name, it's a generic Allow + S3 +
        Resource-matching scanner, not actually role-specific - it works
        identically on a user's or group's policy document.

    Returns a list of row dicts: Username, MatchedBuckets, S3AccessLevel,
    SourcePolicy - one row per matching policy (not merged per user),
    since a user can have more than one policy granting access and each
    is worth surfacing separately for an audit trail.
    """
    log(f"[find_direct_user_access] STEP 3: checking every user's own policies "
        f"for direct access to {buckets}")
    rows = []
    for uname, docs in get_bulk_user_policy_index().items():
        for label, doc in docs:
            matched_buckets, matched_actions = match_role_policy(doc, buckets)
            if matched_buckets:
                log(f"[find_direct_user_access]   -> MATCH: '{uname}' via {label} "
                    f"grants {matched_actions} on {matched_buckets}")
                rows.append(dict(
                    Username=uname,
                    MatchedBuckets=", ".join(sorted(matched_buckets)),
                    S3AccessLevel=classify_s3_access_level(matched_actions),
                    SourcePolicy=label,
                ))
    log(f"[find_direct_user_access] STEP 3 complete: {len(rows)} direct access row(s) found")
    return rows


def user_can_call_assume(labeled_docs, role_arn):
    """Does any of this user's own policies grant sts:AssumeRole on this
    exact role ARN? Returns (True, source_label) for the first match found,
    or (False, None). This is the other half of the two-key system: a
    trust policy can name a user while that user's own permissions never
    grant the matching AssumeRole call - both sides have to agree."""
    log(f"[user_can_call_assume] checking {len(labeled_docs)} document(s) against role {role_arn}")
    for label, doc in labeled_docs:
        doc = decode_doc(doc)
        for stmt in normalize(doc.get("Statement", [])):
            if stmt.get("Effect") != "Allow":
                continue
            if not action_allows_assume(stmt.get("Action", [])):
                continue
            resources = stmt.get("Resource", [])
            resources = [resources] if isinstance(resources, str) else resources
            if any(fnmatch.fnmatchcase(role_arn, r) for r in resources):
                return True, label
    return False, None


def analyze_role_trust(role, matched_bucket_set, matched_action_set):
    """For one bucket-related role, resolve its trust policy down to
    confirmed users wherever possible:

      - direct user ARN   -> resolved directly, cross-checked against that
                              user's own permissions
      - account-root ARN  -> if it's THIS account, every user is tested and
                              only confirmed matches get a row; if it's a
                              different account, reported as unresolvable
      - wildcard / role    -> reported as-is, no further resolution possible

    Returns a list of row dicts.
    """
    log(f"[analyze_role_trust] STEP 2: analyzing trust policy for role '{role['RoleName']}'")
    rows = []
    rname, rarn = role["RoleName"], role["Arn"]
    bucket_str = ", ".join(sorted(matched_bucket_set))
    access_level = classify_s3_access_level(matched_action_set)
    trust = decode_doc(role.get("AssumeRolePolicyDocument", {}))
    own_account_id = get_own_account_id()

    def base_row(**kwargs):
        row = dict(RoleName=rname, RoleArn=rarn, MatchedBuckets=bucket_str,
                   S3AccessLevel=access_level, MatchingPolicy="", Notes="")
        row.update(kwargs)
        return row

    for stmt in normalize(trust.get("Statement", [])):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})

        if principal == "*":
            rows.append(base_row(PrincipalType="Wildcard", PrincipalName="ANYONE",
                                  TrustType="wildcard", PermissionConfirmed="N/A",
                                  Notes="Anyone can assume - review urgently"))
            continue

        if not isinstance(principal, dict):
            continue

        aws_p = principal.get("AWS", [])
        aws_p = [aws_p] if isinstance(aws_p, str) else aws_p

        for p in aws_p:
            if p.endswith(":root"):
                acct = p.split(":")[4]
                if acct == own_account_id:
                    # Root trust to OUR account: test every user and keep
                    # only the ones actually confirmed - per the requested
                    # approach, unconfirmed users are not listed. Pulled
                    # from one bulk fetch instead of a separate API round
                    # trip per user.
                    log(f"[analyze_role_trust]   account-root trust matches our own "
                        f"account ({acct}) - testing every user")
                    for uname, docs in get_bulk_user_policy_index().items():
                        confirmed, matched_policy = user_can_call_assume(docs, rarn)
                        if confirmed:
                            rows.append(base_row(PrincipalType="User", PrincipalName=uname,
                                                  TrustType="account-root-resolved",
                                                  PermissionConfirmed="Yes",
                                                  MatchingPolicy=matched_policy,
                                                  Notes="Resolved from account-root trust"))
                else:
                    rows.append(base_row(PrincipalType="Account",
                                          PrincipalName=f"account {acct} (root)",
                                          TrustType="account-root-external",
                                          PermissionConfirmed="N/A",
                                          Notes="Different AWS account - cannot verify "
                                                "individual users from this profile"))
            elif ":user/" in p:
                uname = p.split("/")[-1]
                docs = get_user_policy_docs(uname)
                confirmed, matched_policy = user_can_call_assume(docs, rarn)
                rows.append(base_row(PrincipalType="User", PrincipalName=uname,
                                      TrustType="direct-user",
                                      PermissionConfirmed="Yes" if confirmed else
                                      "No (trust allows, no matching permission found)",
                                      MatchingPolicy=matched_policy or ""))
            elif ":role/" in p:
                other_role = p.split("/")[-1]
                rows.append(base_row(PrincipalType="Role", PrincipalName=other_role,
                                      TrustType="direct-role", PermissionConfirmed="N/A",
                                      Notes="Role-to-role trust chain"))
            else:
                rows.append(base_row(PrincipalType="External/Service", PrincipalName=p,
                                      TrustType="external", PermissionConfirmed="N/A",
                                      Notes="Not a recognizable user/role ARN"))

    log(f"[analyze_role_trust] role '{role['RoleName']}' produced {len(rows)} row(s)")
    return rows


def style_header(ws, headers):
    """Header row styling: bold white text on a dark fill, frozen so it
    stays visible while scrolling, and an autofilter on every column."""
    log(f"[style_header] writing header row on sheet '{ws.title}': {headers}")
    ws.append(headers)
    for col_idx, _ in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(vertical="center")
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}1"


def autosize(ws, headers):
    """Widen each column to fit its longest value, capped at 60 characters."""
    log(f"[autosize] sizing {len(headers)} column(s) on sheet '{ws.title}'")
    for col_idx, header in enumerate(headers, start=1):
        max_len = len(header)
        col_letter = get_column_letter(col_idx)
        for cell in ws[col_letter]:
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[col_letter].width = min(max_len + 3, 60)


def build_workbook(rows, direct_rows, output_path, buckets, role_count):
    """Turn the flat list of rows from analyze_role_trust() (role-based
    access) and find_direct_user_access() (direct, no-role access) into
    the final formatted .xlsx. Splits the role-based rows into the two
    report sheets by PrincipalType, writes the direct-access rows to their
    own sheet, styles each, then adds a Summary sheet built from live
    COUNTIF/COUNTA formulas so it stays accurate if the data is edited."""
    log(f"[build_workbook] STEP 4: building workbook '{output_path}' from "
        f"{len(rows)} role-based row(s) and {len(direct_rows)} direct-access row(s)")
    wb = Workbook()

    # --- Sheet 1: User Assignments (only confirmed users land here) ---
    ws1 = wb.active
    ws1.title = "User Assignments"
    headers1 = ["RoleName", "RoleArn", "MatchedBuckets", "S3AccessLevel",
                "Username", "TrustType", "PermissionConfirmed", "MatchingPolicy", "Notes"]
    style_header(ws1, headers1)

    user_rows = [r for r in rows if r["PrincipalType"] == "User"]
    for r in user_rows:
        ws1.append([r["RoleName"], r["RoleArn"], r["MatchedBuckets"], r["S3AccessLevel"],
                    r["PrincipalName"], r["TrustType"], r["PermissionConfirmed"],
                    r["MatchingPolicy"], r["Notes"]])
        row_idx = ws1.max_row
        for col in range(1, 10):
            ws1.cell(row=row_idx, column=col).font = BODY_FONT
        confirmed_cell = ws1.cell(row=row_idx, column=7)
        if r["PermissionConfirmed"] == "Yes":
            confirmed_cell.font = GREEN_FONT
        elif r["PermissionConfirmed"].startswith("No"):
            confirmed_cell.font = RED_FONT
    autosize(ws1, headers1)

    # --- Sheet 2: Account & Wildcard Trusts (unresolvable cases) ---
    ws2 = wb.create_sheet("Account & Wildcard Trusts")
    headers2 = ["RoleName", "RoleArn", "MatchedBuckets", "S3AccessLevel",
                "PrincipalType", "PrincipalName", "TrustType", "Notes"]
    style_header(ws2, headers2)

    review_rows = [r for r in rows if r["PrincipalType"] != "User"]
    for r in review_rows:
        ws2.append([r["RoleName"], r["RoleArn"], r["MatchedBuckets"], r["S3AccessLevel"],
                    r["PrincipalType"], r["PrincipalName"], r["TrustType"], r["Notes"]])
        row_idx = ws2.max_row
        for col in range(1, 9):
            ws2.cell(row=row_idx, column=col).font = BODY_FONT
        if r["TrustType"] == "wildcard":
            for col in range(1, 9):
                ws2.cell(row=row_idx, column=col).fill = WILDCARD_FILL
        elif r["TrustType"] == "account-root-external":
            for col in range(1, 9):
                ws2.cell(row=row_idx, column=col).fill = ROOT_FILL
    autosize(ws2, headers2)

    # --- Sheet 3: Direct User Access (no role involved at all) ---
    ws3d = wb.create_sheet("Direct User Access")
    headers3d = ["Username", "MatchedBuckets", "S3AccessLevel", "SourcePolicy"]
    style_header(ws3d, headers3d)

    for r in direct_rows:
        ws3d.append([r["Username"], r["MatchedBuckets"], r["S3AccessLevel"], r["SourcePolicy"]])
        row_idx = ws3d.max_row
        for col in range(1, 5):
            ws3d.cell(row=row_idx, column=col).font = BODY_FONT
    autosize(ws3d, headers3d)

    # --- Sheet 4: Summary ---
    ws3 = wb.create_sheet("Summary")
    ws3.append(["Metric", "Count"])
    ws3["A1"].font = HEADER_FONT
    ws3["B1"].font = HEADER_FONT
    ws3["A1"].fill = HEADER_FILL
    ws3["B1"].fill = HEADER_FILL

    last1 = max(len(user_rows) + 1, 2)
    last2 = max(len(review_rows) + 1, 2)
    last3 = max(len(direct_rows) + 1, 2)

    summary_rows = [
        ("Buckets analyzed", len(buckets)),
        ("Roles related to those buckets", role_count),
        ("Total confirmed user-role mappings", f"=COUNTA('User Assignments'!E2:E{last1})"),
        ("  - via direct user trust", f"=COUNTIF('User Assignments'!F2:F{last1},\"direct-user\")"),
        ("  - via account-root trust resolution", f"=COUNTIF('User Assignments'!F2:F{last1},\"account-root-resolved\")"),
        ("Trust-only, unconfirmed (direct-user case)", f"=COUNTIF('User Assignments'!G2:G{last1},\"No*\")"),
        ("Wildcard trusts (anyone can assume)", f"=COUNTIF('Account & Wildcard Trusts'!G2:G{last2},\"wildcard\")"),
        ("External account-root trusts (can't verify)", f"=COUNTIF('Account & Wildcard Trusts'!G2:G{last2},\"account-root-external\")"),
        ("Role-to-role trust chains", f"=COUNTIF('Account & Wildcard Trusts'!G2:G{last2},\"direct-role\")"),
        ("External/unrecognized principals", f"=COUNTIF('Account & Wildcard Trusts'!G2:G{last2},\"external\")"),
        ("Direct (no-role) user access grants", f"=COUNTA('Direct User Access'!A2:A{last3})"),
    ]
    for label, value in summary_rows:
        ws3.append([label, value])
        row_idx = ws3.max_row
        ws3.cell(row=row_idx, column=1).font = BODY_FONT
        ws3.cell(row=row_idx, column=2).font = BODY_FONT
    ws3.column_dimensions["A"].width = 48
    ws3.column_dimensions["B"].width = 12

    wb.save(output_path)
    log(f"[build_workbook] STEP 4 complete: saved '{output_path}' "
        f"({len(user_rows)} user row(s), {len(review_rows)} review row(s), "
        f"{len(direct_rows)} direct-access row(s))")


def main():
    """Entry point. Args are bucket names, optionally followed by an
    output path ending in .xlsx, and --verbose anywhere in the args."""
    global VERBOSE
    args = sys.argv[1:]

    if "--verbose" in args:
        VERBOSE = True
        args = [a for a in args if a != "--verbose"]

    log("[main] STEP 0: starting workflow")
    if not args:
        print("Usage: python3 role_user_assume_mapping.py [--verbose] <bucket1> [bucket2 ...] [output.xlsx]")
        sys.exit(1)

    if args[-1].lower().endswith(".xlsx"):
        output_path, buckets = args[-1], args[:-1]
    else:
        output_path, buckets = "role_user_assume_mapping.xlsx", args

    if not buckets:
        print("No buckets given.")
        sys.exit(1)

    log(f"[main] output_path={output_path}, buckets={buckets}")

    matched_roles = get_bucket_related_roles(buckets)
    if not matched_roles:
        print("No roles found with policies referencing the given bucket(s).")

    log(f"[main] STEP 2: analyzing trust policies for {len(matched_roles)} matched role(s)")
    rows = []
    for role, matched_bucket_set, matched_action_set in matched_roles:
        rows.extend(analyze_role_trust(role, matched_bucket_set, matched_action_set))

    log(f"[main] STEP 3: checking for direct (no-role) user access")
    direct_rows = find_direct_user_access(buckets)

    log(f"[main] STEP 4: writing workbook from {len(rows)} role-based row(s) "
        f"and {len(direct_rows)} direct-access row(s)")
    build_workbook(rows, direct_rows, output_path, buckets, len(matched_roles))
    log("[main] STEP 5: done")
    confirmed_count = sum(1 for r in rows if r["PrincipalType"] == "User")
    print(f"Wrote {output_path} ({len(matched_roles)} related role(s), "
          f"{confirmed_count} confirmed user mapping(s) via roles, "
          f"{len(direct_rows)} direct (no-role) access grant(s), {len(rows)} total role-based row(s))")


if __name__ == "__main__":
    main()
