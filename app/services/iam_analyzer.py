"""Conservative IAM identity-policy subset evaluator for SentinelX demos.

This is deliberately not a replacement for AWS IAM policy simulation. It supports
Action/NotAction-free statements with Action, Resource, Effect and simple matching.
Statements containing Condition or unsupported policy constructs produce an
indeterminate result rather than an optimistic allow.
"""
import fnmatch
from typing import Any
from app.models.iam import PolicyDocument, PolicyStatement, PermissionRequest, PermissionDecision, PolicyFinding

UNSUPPORTED_KEYS = {'NotAction', 'NotResource', 'Principal', 'NotPrincipal'}
WILDCARD_ADMIN_ACTIONS = {'*', 'iam:*', 's3:*', 'ec2:*'}
SENSITIVE_ACTION_PREFIXES = ('iam:', 'organizations:', 'kms:', 'sts:')
DESTRUCTIVE_FRAGMENTS = ('delete', 'putbucketpolicy', 'putrolepolicy', 'attach', 'passrole', 'createaccesskey')

def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]

def _matches(patterns, value, *, case_sensitive=False):
    if case_sensitive:
        return any(fnmatch.fnmatchcase(value, str(pattern)) for pattern in patterns)
    return any(fnmatch.fnmatchcase(value.lower(), str(pattern).lower()) for pattern in patterns)

def normalize_statements(document: dict[str, Any]):
    raw = document.get('Statement', [])
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError('Policy Statement must be an object or array.')
    statements = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise ValueError(f'Statement {index} must be an object.')
        effect = item.get('Effect')
        if effect not in ('Allow', 'Deny'):
            raise ValueError(f'Statement {index} must have Effect Allow or Deny.')
        statements.append(item)
    return statements

def evaluate_policy(document: dict[str, Any], requests: list[PermissionRequest]):
    statements = normalize_statements(document)
    decisions = []
    for req in requests:
        allow_ids, deny_ids, uncertain_ids = [], [], []
        for index, stmt in enumerate(statements, start=1):
            sid = str(stmt.get('Sid') or f'Statement-{index}')
            # Unsupported constructs can invert or constrain matching; never infer allow.
            unsupported = any(k in stmt for k in UNSUPPORTED_KEYS)
            if unsupported:
                uncertain_ids.append(sid)
                continue
            actions = _as_list(stmt.get('Action'))
            resources = _as_list(stmt.get('Resource'))
            if not actions or not resources:
                uncertain_ids.append(sid)
                continue
            if not (_matches(actions, req.action) and _matches(resources, req.resource, case_sensitive=True)):
                continue
            if stmt.get('Condition'):
                uncertain_ids.append(sid)
                continue
            (allow_ids if stmt['Effect'] == 'Allow' else deny_ids).append(sid)

        if deny_ids:
            decision, explanation, matches = 'explicit_deny', 'An applicable explicit Deny overrides any matching Allow statement in this identity-policy subset.', deny_ids + allow_ids
        elif uncertain_ids:
            decision, explanation, matches = 'indeterminate', 'A matching or potentially relevant statement uses unsupported policy logic (for example Condition, NotAction or NotResource); verify with AWS IAM policy evaluation.', uncertain_ids + allow_ids
        elif allow_ids:
            decision, explanation, matches = 'allowed', 'At least one matching Allow statement applies and no matching explicit Deny was found in the supplied policy document.', allow_ids
        else:
            decision, explanation, matches = 'not_covered', 'No supplied statement explicitly allows this action on this resource. This subset evaluator does not establish the caller’s final AWS authorization.', []
        decisions.append(PermissionDecision(action=req.action, resource=req.resource, decision=decision,
                                            matched_statements=matches, explanation=explanation))

    findings = analyze_policy_shape(statements)
    return decisions, findings

def analyze_policy_shape(statements: list[dict[str, Any]]):
    findings = []
    for index, stmt in enumerate(statements, start=1):
        sid = str(stmt.get('Sid') or f'Statement-{index}')
        actions, resources = _as_list(stmt.get('Action')), _as_list(stmt.get('Resource'))
        if stmt.get('Effect') == 'Allow' and ('*' in actions or '*' in resources):
            findings.append(PolicyFinding(code='IAM-WILDCARD-ALLOW', severity='high',
                title='Broad wildcard Allow statement',
                detail='This statement uses Action "*" or Resource "*". Review whether the scope can be narrowed.', statement_ids=[sid]))
        if stmt.get('Effect') == 'Allow' and any(str(a).lower() in WILDCARD_ADMIN_ACTIONS for a in actions):
            findings.append(PolicyFinding(code='IAM-BROAD-SERVICE-ALLOW', severity='high',
                title='Broad service-level permissions',
                detail='The statement grants a broad service wildcard. Replace it with the minimum required actions.', statement_ids=[sid]))
        flattened = [str(a).lower() for a in actions]
        if stmt.get('Effect') == 'Allow' and any(any(fragment in action for fragment in DESTRUCTIVE_FRAGMENTS) for action in flattened):
            findings.append(PolicyFinding(code='IAM-SENSITIVE-ACTION', severity='medium',
                title='Sensitive IAM or destructive action present',
                detail='Review the business need, resource scope, principal trust and approval for this action.', statement_ids=[sid]))
        if stmt.get('Condition'):
            findings.append(PolicyFinding(code='IAM-CONDITION-REVIEW', severity='info',
                title='Condition requires full policy evaluation',
                detail='SentinelX does not evaluate IAM Condition operators in this release; matching requests are marked indeterminate.', statement_ids=[sid]))
        if any(k in stmt for k in UNSUPPORTED_KEYS):
            findings.append(PolicyFinding(code='IAM-UNSUPPORTED-CONSTRUCT', severity='info',
                title='Unsupported policy construct present',
                detail='NotAction, NotResource or principal-based constructs are outside this identity-policy subset evaluator.', statement_ids=[sid]))
    if not findings:
        findings.append(PolicyFinding(code='IAM-NO-SHAPE-FINDING', severity='info',
            title='No configured policy-shape heuristic triggered',
            detail='This does not mean the policy is safe; it only means the current heuristics found no listed pattern.', statement_ids=[]))
    return findings
