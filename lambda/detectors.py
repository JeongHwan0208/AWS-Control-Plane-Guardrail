import json
from config import (
    PROTECTED_ROLES,
    ALLOWED_EXTERNAL_ACCOUNT_IDS,
    ADMIN_POLICY_ARN,
    DANGEROUS_PORTS,
)


def detect_r1_admin_policy_attach(evt):
    """R1: 고위험 관리자 정책 연결"""
    event_name = evt["event_name"]
    params = evt["request_parameters"]

    if event_name not in ("AttachUserPolicy", "AttachRolePolicy", "AddUserToGroup"):
        return None

    policy_arn = params.get("policyArn", "")
    if policy_arn != ADMIN_POLICY_ARN:
        return None

    if event_name == "AttachUserPolicy":
        target_user = params.get("userName", "")
        actor_user = evt["principal_arn"].split("/")[-1] if evt["principal_arn"] else ""
        if target_user == actor_user:
            return {"rule_id": "R1", "severity": "Critical",
                     "reason": f"{actor_user}가 자기 자신에게 AdministratorAccess를 부여함"}
        return {"rule_id": "R1", "severity": "High",
                 "reason": f"{target_user}에게 AdministratorAccess가 연결됨"}

    if event_name == "AttachRolePolicy":
        target_role = params.get("roleName", "")
        if target_role in PROTECTED_ROLES:
            return {"rule_id": "R1", "severity": "Critical",
                     "reason": f"보호 대상 Role({target_role})에 AdministratorAccess가 연결됨"}
        return {"rule_id": "R1", "severity": "High",
                 "reason": f"Role({target_role})에 AdministratorAccess가 연결됨"}

    return {"rule_id": "R1", "severity": "High", "reason": "관리자 그룹에 사용자가 추가됨"}


def detect_r2_trust_policy_backdoor(evt):
    """R2: Role Trust Policy 백도어"""
    if evt["event_name"] != "UpdateAssumeRolePolicy":
        return None

    raw_doc = evt["request_parameters"].get("policyDocument", "")
    try:
        policy_doc = json.loads(raw_doc) if isinstance(raw_doc, str) else raw_doc
    except (json.JSONDecodeError, TypeError):
        return {"rule_id": "R2", "severity": "Medium", "reason": "Trust Policy 파싱 실패 — 수동 확인 필요"}

    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        principal = stmt.get("Principal", {})
        if principal == "*":
            return {"rule_id": "R2", "severity": "Critical", "reason": "Principal이 '*'로 설정됨"}

        aws_principal = principal.get("AWS") if isinstance(principal, dict) else None
        if aws_principal:
            principals = [aws_principal] if isinstance(aws_principal, str) else aws_principal
            for p in principals:
                if p == "*":
                    return {"rule_id": "R2", "severity": "Critical", "reason": "Principal이 '*'로 설정됨"}
                account_id = p.split("::")[-1].split(":")[0] if "::" in p else p
                if account_id not in ALLOWED_EXTERNAL_ACCOUNT_IDS and account_id != evt["account_id"]:
                    return {"rule_id": "R2", "severity": "Critical",
                             "reason": f"허용되지 않은 외부 계정({account_id})이 Trust Policy에 추가됨"}

    return {"rule_id": "R2", "severity": "Low", "reason": "허용된 범위 내 Trust Policy 변경"}


def detect_r3_audit_disabled(evt):
    """R3: 감사 체계 무력화"""
    if evt["event_name"] not in ("StopLogging", "DeleteTrail"):
        return None
    return {"rule_id": "R3", "severity": "Critical",
             "reason": f"CloudTrail 감사 기능이 무력화됨 ({evt['event_name']})"}


def _extract_ingress_rules(params):
    # ModifySecurityGroupRules는 구조가 달라서 미지원
    rules = []
    ip_permissions = params.get("ipPermissions", {}).get("items", [])
    for perm in ip_permissions:
        protocol = perm.get("ipProtocol", "")
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")
        ip_ranges = perm.get("ipRanges", {}).get("items", [])
        for ip_range in ip_ranges:
            cidr = ip_range.get("cidrIp", "")
            rules.append((cidr, from_port, to_port, protocol))
        ipv6_ranges = perm.get("ipv6Ranges", {}).get("items", [])
        for ipv6_range in ipv6_ranges:
            cidr = ipv6_range.get("cidrIpv6", "")
            rules.append((cidr, from_port, to_port, protocol))
    return rules


def detect_r4_security_group_exposure(evt):
    """R4: Security Group 위험 포트 전체 공개"""
    if evt["event_name"] != "AuthorizeSecurityGroupIngress":
        return None

    rules = _extract_ingress_rules(evt["request_parameters"])
    for cidr, from_port, to_port, protocol in rules:
        if cidr not in ("0.0.0.0/0", "::/0"):
            continue

        if protocol == "-1" or (from_port == 0 and to_port == 65535):
            return {"rule_id": "R4", "severity": "Critical",
                     "reason": f"{cidr}로 전체 포트/프로토콜이 공개됨"}

        if from_port is None or to_port is None:
            continue

        if from_port in (80, 443) and to_port in (80, 443):
            continue

        matched_ports = [p for p in DANGEROUS_PORTS if from_port <= p <= to_port]
        if matched_ports:
            return {"rule_id": "R4", "severity": "High",
                     "reason": f"{cidr}로 위험 포트({matched_ports})가 공개됨"}

    return None


def detect_r5_s3_public_access_weakening(evt):
    """R5: S3 Public Access Guardrail Weakening (PutBucketAcl 미지원)"""
    event_name = evt["event_name"]
    params = evt["request_parameters"]

    if event_name == "DeletePublicAccessBlock":
        return {"rule_id": "R5", "severity": "High",
                 "reason": "S3 Public Access Block이 완전히 해제됨"}

    if event_name == "PutPublicAccessBlock":
        config_block = params.get("publicAccessBlockConfiguration", {})
        flags = [
            config_block.get("blockPublicAcls", True),
            config_block.get("ignorePublicAcls", True),
            config_block.get("blockPublicPolicy", True),
            config_block.get("restrictPublicBuckets", True),
        ]
        if all(f is False for f in flags):
            return {"rule_id": "R5", "severity": "High",
                     "reason": "Public Access Block 4개 항목이 모두 해제됨"}
        if any(f is False for f in flags):
            return {"rule_id": "R5", "severity": "Medium",
                     "reason": "Public Access Block 일부 항목이 해제됨"}
        return None

    if event_name == "PutBucketPolicy":
        raw_policy = params.get("bucketPolicy", "")
        try:
            policy = json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
        except (json.JSONDecodeError, TypeError):
            return {"rule_id": "R5", "severity": "Medium", "reason": "버킷 정책 파싱 실패 — 수동 확인 필요"}

        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                return {"rule_id": "R5", "severity": "Critical",
                         "reason": "버킷 정책에 Principal='*'(전체 공개) 설정이 적용됨"}

    return None


def detect_r6_compute_abuse(evt):
    """R6: 비정상 컴퓨팅 자원 요청 (단일 이벤트 신호, 시퀀스 연결 없음)"""
    event_name = evt["event_name"]
    params = evt["request_parameters"]

    if event_name == "RunInstances" and params.get("dryRun") is True:
        return {"rule_id": "R6", "severity": "Low",
                 "reason": "DryRun RunInstances 호출 — 권한 사전 검증 정찰 신호"}

    if event_name in ("CreateRole", "CreateServiceLinkedRole"):
        return {"rule_id": "R6", "severity": "Low",
                 "reason": f"{event_name} 호출됨 — 단독으로는 정상 운영 행위일 수 있음, 시퀀스 연결 필요"}

    if event_name == "CreateFleet":
        return {"rule_id": "R6", "severity": "Medium",
                 "reason": "CreateFleet 호출 — 대량 인스턴스 요청 가능성"}

    return None
