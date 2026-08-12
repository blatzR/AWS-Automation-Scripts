#!/usr/bin/env python3
"""
For every IAM user, reports whether they have permission to call
sts:AssumeRole (or a variant like AssumeRoleWithSAML/WebIdentity), and
which specific roles that permission covers.

This checks the identity side only: does the USER have an IAM policy
(direct or group-inherited) granting sts:AssumeRole on some role ARN.
It does NOT check whether the target role's trust policy actually allows
that user in return - both sides are required for the assume to succeed.
(See the trust-policy side check from earlier in this session for that.)

Usage: python3 check-users-with-assumeRole.py
Set the AWS CLI profile.
"""
import json, subprocess, sys, fnmatch, urllib.parse

PROFILE = "your-profile-here"


def run_aws(*args):
    r = subprocess.run(["aws"] + list(args) + ["--profile", PROFILE, "--output", "json"],
                        capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    return json.loads(r.stdout)


def decode_doc(doc):
    if isinstance(doc, str):
        doc = json.loads(urllib.parse.unquote(doc))
    return doc


def normalize(x):
    return [x] if isinstance(x, dict) else x


def action_allows_assume(actions):
    actions = [actions] if isinstance(actions, str) else actions
    for a in actions:
        al = a.lower()
        if al == "*" or al == "sts:*" or al.startswith("sts:assumerole"):
            return True
    return False


def matched_roles(doc, role_arns_by_name):
    """Return (set of matched role names, has_condition) for a policy document."""
    doc = decode_doc(doc)
    matched = set()
    has_condition = False
    for stmt in normalize(doc.get("Statement", [])):
        if stmt.get("Effect") != "Allow":
            continue
        if not action_allows_assume(stmt.get("Action", [])):
            continue
        if stmt.get("Condition"):
            has_condition = True
        resources = stmt.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        for r in resources:
            for rname, rarn in role_arns_by_name.items():
                if fnmatch.fnmatchcase(rarn, r):
                    matched.add(rname)
    return matched, has_condition


def format_roles(role_set, all_role_names):
    if not role_set:
        return "(none)"
    if role_set == set(all_role_names):
        return "ALL ROLES"
    return ", ".join(sorted(role_set))


def main():
    data = run_aws("iam", "get-account-authorization-details")
    if not data:
        sys.stderr.write("Failed to fetch IAM data. Check credentials/profile.\n")
        sys.exit(1)

    role_arns_by_name = {r["RoleName"]: r["Arn"] for r in data.get("RoleDetailList", [])}
    all_role_names = list(role_arns_by_name.keys())

    groups = {g["GroupName"]: g for g in data.get("GroupDetailList", [])}
    policy_docs = {p["Arn"]: (p["PolicyName"], v["Document"])
                    for p in data.get("Policies", [])
                    for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")}

    any_found = False

    for user in data.get("UserDetailList", []):
        uname = user["UserName"]
        findings = []  # (source, detail, role_set, has_condition)

        # Directly attached managed policies
        for att in user.get("AttachedManagedPolicies", []):
            arn = att["PolicyArn"]
            if arn in policy_docs:
                pname, doc = policy_docs[arn]
                roles, cond = matched_roles(doc, role_arns_by_name)
                if roles:
                    findings.append(("Direct - Managed Policy", pname, roles, cond))

        # Inline policies on the user
        for pol in user.get("UserPolicyList", []):
            roles, cond = matched_roles(pol["PolicyDocument"], role_arns_by_name)
            if roles:
                findings.append(("Direct - Inline Policy", pol["PolicyName"], roles, cond))

        # Group-inherited policies
        for gname in user.get("GroupList", []):
            group = groups.get(gname)
            if not group:
                continue
            for att in group.get("AttachedManagedPolicies", []):
                arn = att["PolicyArn"]
                if arn in policy_docs:
                    pname, doc = policy_docs[arn]
                    roles, cond = matched_roles(doc, role_arns_by_name)
                    if roles:
                        findings.append((f"Group '{gname}' - Managed Policy", pname, roles, cond))
            for pol in group.get("GroupPolicyList", []):
                roles, cond = matched_roles(pol["PolicyDocument"], role_arns_by_name)
                if roles:
                    findings.append((f"Group '{gname}' - Inline Policy", pol["PolicyName"], roles, cond))

        if findings:
            any_found = True
            print(f"\n=== {uname} ===")
            for source, detail, roles, cond in findings:
                cond_note = "  [has Condition - review it, e.g. MFA/ExternalId requirement]" if cond else ""
                print(f"  YES - {source}: {detail}{cond_note}")
                print(f"        can assume: {format_roles(roles, all_role_names)}")

    if not any_found:
        print("No users found with sts:AssumeRole permissions.")


if __name__ == "__main__":
    main()
