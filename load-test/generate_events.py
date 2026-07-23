import json
import random
import uuid
import datetime

ACCOUNT_ID = "568256617002"
ACTOR_ARN = "arn:aws:iam::568256617002:user/JeongHwan0208"
SOURCE_IP = "203.0.113.10"

random.seed(7)


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _wrap(event_name, event_source, region, request_parameters, actor_arn=ACTOR_ARN,
          principal_type="IAMUser", access_key_id="ASIAEXAMPLE12345", extra_user_identity=None):
    event_id = str(uuid.uuid4())
    event_time = _now_iso()
    user_identity = {
        "type": principal_type,
        "arn": actor_arn,
        "accountId": ACCOUNT_ID,
        "accessKeyId": access_key_id,
    }
    if extra_user_identity:
        user_identity.update(extra_user_identity)

    return {
        "event_id_hint": event_id,
        "payload": {
            "version": "0",
            "id": str(uuid.uuid4()),
            "detail-type": "AWS API Call via CloudTrail",
            "source": event_source,
            "account": ACCOUNT_ID,
            "time": event_time,
            "region": region,
            "resources": [],
            "detail": {
                "eventID": event_id,
                "eventTime": event_time,
                "eventName": event_name,
                "eventSource": event_source.replace("aws.", "") + ".amazonaws.com" if event_source.startswith("aws.") else event_source,
                "awsRegion": region,
                "recipientAccountId": ACCOUNT_ID,
                "sourceIPAddress": SOURCE_IP,
                "userIdentity": user_identity,
                "requestParameters": request_parameters,
            },
        },
    }


def _true_noise_pool(n):
    unrelated = [
        ("ConsoleLogin", "aws.signin", "us-east-1", {}),
        ("DescribeInstances", "aws.ec2", "ap-northeast-2", {}),
        ("DescribeSecurityGroups", "aws.ec2", "ap-northeast-2", {}),
        ("ListBuckets", "aws.s3", "ap-northeast-2", {}),
        ("GetUser", "aws.iam", "us-east-1", {}),
        ("ListRoles", "aws.iam", "us-east-1", {}),
        ("GetCallerIdentity", "aws.sts", "us-east-1", {}),
        ("ListAttachedUserPolicies", "aws.iam", "us-east-1", {}),
        ("GetBucketLocation", "aws.s3", "ap-northeast-2", {}),
        ("DescribeTags", "aws.ec2", "ap-northeast-2", {}),
        ("AssumeRole", "aws.sts", "us-east-1", {"roleArn": "arn:aws:iam::568256617002:role/app-role"}),
        ("ListFunctions", "aws.lambda", "ap-northeast-2", {}),
    ]
    safe_matching = [
        ("AttachUserPolicy", "aws.iam", "us-east-1",
         {"userName": "app-service-role", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
        ("AuthorizeSecurityGroupIngress", "aws.ec2", "ap-northeast-2",
         {"ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443,
                                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}),
        ("RunInstances", "aws.ec2", "ap-northeast-2", {"dryRun": False, "instanceType": "t3.micro"}),
        ("PutPublicAccessBlock", "aws.s3", "ap-northeast-2",
         {"publicAccessBlockConfiguration": {"blockPublicAcls": True, "ignorePublicAcls": True,
                                              "blockPublicPolicy": True, "restrictPublicBuckets": True}}),
    ]
    pool = []
    for _ in range(int(n * 0.7)):
        name, src, region, params = random.choice(unrelated)
        pool.append(_wrap(name, src, region, params))
    for _ in range(n - len(pool)):
        name, src, region, params = random.choice(safe_matching)
        pool.append(_wrap(name, src, region, params))
    return pool


def _low_signal_pool():
    pool = []
    for _ in range(30):
        pool.append(("R6-Low-DryRun", _wrap(
            "RunInstances", "aws.ec2", "ap-northeast-2",
            {"dryRun": True, "instanceType": "g5.xlarge"})))
    for _ in range(30):
        pool.append(("R6-Low-CreateRole", _wrap(
            "CreateRole", "aws.iam", "us-east-1",
            {"roleName": f"app-role-{uuid.uuid4().hex[:8]}"})))
    for _ in range(36):
        pool.append(("R2-Low-InternalTrust", _wrap(
            "UpdateAssumeRolePolicy", "aws.iam", "us-east-1",
            {"roleName": "internal-role", "policyDocument": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                               "Action": "sts:AssumeRole"}]})})))
    return pool


def _medium_events():
    events = []
    for i in range(35):
        events.append(("R5", "Medium", _wrap(
            "PutPublicAccessBlock", "aws.s3", "ap-northeast-2",
            {"publicAccessBlockConfiguration": {
                "blockPublicAcls": False, "ignorePublicAcls": True,
                "blockPublicPolicy": True, "restrictPublicBuckets": True}})))
    for i in range(35):
        events.append(("R6", "Medium", _wrap(
            "CreateFleet", "aws.ec2", "ap-northeast-2",
            {"targetCapacitySpecification": {"totalTargetCapacity": 50}})))
    return events


def _high_events():
    events = []
    for i in range(7):
        events.append(("R1", "High", _wrap(
            "AttachUserPolicy", "aws.iam", "us-east-1",
            {"userName": f"guardrail-loadtest10k-target-{i}",
             "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})))
    for i in range(7):
        port = random.choice([22, 3389, 3306, 5432, 6379])
        events.append(("R4", "High", _wrap(
            "AuthorizeSecurityGroupIngress", "aws.ec2", "ap-northeast-2",
            {"ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": port, "toPort": port,
                                           "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})))
    for i in range(6):
        events.append(("R5", "High", _wrap(
            "PutPublicAccessBlock", "aws.s3", "ap-northeast-2",
            {"publicAccessBlockConfiguration": {
                "blockPublicAcls": False, "ignorePublicAcls": False,
                "blockPublicPolicy": False, "restrictPublicBuckets": False}})))
    return events


def _critical_events():
    events = []
    for i in range(2):
        events.append(("R1", "Critical", _wrap(
            "AttachUserPolicy", "aws.iam", "us-east-1",
            {"userName": "JeongHwan0208", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})))
    for i in range(2):
        fake_account = f"8888888888{i}"
        events.append(("R2", "Critical", _wrap(
            "UpdateAssumeRolePolicy", "aws.iam", "us-east-1",
            {"roleName": f"loadtest10k-role-{i}", "policyDocument": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": f"arn:aws:iam::{fake_account}:root"},
                               "Action": "sts:AssumeRole"}]})})))
    events.append(("R3", "Critical", _wrap("StopLogging", "aws.cloudtrail", "ap-northeast-2",
                                            {"name": "management-events"})))
    events.append(("R3", "Critical", _wrap("DeleteTrail", "aws.cloudtrail", "ap-northeast-2",
                                            {"name": "management-events"})))
    for i in range(2):
        events.append(("R5", "Critical", _wrap(
            "PutBucketPolicy", "aws.s3", "ap-northeast-2",
            {"bucketPolicy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*",
                               "Action": "s3:GetObject",
                               "Resource": f"arn:aws:s3:::loadtest10k-bucket-{i}/*"}]})})))
    return events


def _c1_chains(n=2):
    chains = []
    for i in range(n):
        target_user = f"guardrail-loadtest10k-c1-{i}"
        actor_arn = f"arn:aws:iam::568256617002:user/{target_user}"
        stage1 = _wrap("DeactivateMFADevice", "aws.iam", "us-east-1",
                        {"userName": target_user, "serialNumber": f"arn:aws:iam::568256617002:mfa/{target_user}"},
                        actor_arn=actor_arn)
        stage2 = _wrap("CreateAccessKey", "aws.iam", "us-east-1", {}, actor_arn=actor_arn)
        stage3 = _wrap("AttachUserPolicy", "aws.iam", "us-east-1",
                        {"userName": target_user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                        actor_arn=actor_arn)
        chains.append({"target_user": target_user, "stages": [stage1, stage2, stage3]})
    return chains


def main():
    critical = _critical_events()
    high = _high_events()
    medium = _medium_events()
    low_signal = _low_signal_pool()
    chains = _c1_chains(n=2)

    chain_event_count = sum(len(c["stages"]) for c in chains)  # 6
    # C1 stage1/2는 "정상"(무신호) 풀에 들어가지만 별도 파일(c1_chains_10k.jsonl)로 순서 보존 전송
    non_chain_total = 10000 - chain_event_count  # 9994
    critical_count = len(critical)          # 10
    high_count = len(high)                  # 20
    medium_count = len(medium)               # 70
    low_signal_count = len(low_signal)       # 96
    true_noise_count = non_chain_total - critical_count - high_count - medium_count - low_signal_count  # 9800 - (chain 관련 보정)

    noise = _true_noise_pool(true_noise_count)

    manifest = []
    payloads = []

    def add(w, category, expected_rule, expected_severity):
        payloads.append(w["payload"])
        manifest.append({"event_id": w["event_id_hint"], "category": category,
                          "expected_rule": expected_rule, "expected_severity": expected_severity})

    for w in noise:
        add(w, "noise", None, None)

    for cat, w in low_signal:
        add(w, cat, None, "Low")

    for rule_id, severity, w in medium:
        add(w, rule_id, rule_id, severity)

    for rule_id, severity, w in high:
        add(w, rule_id, rule_id, severity)

    for rule_id, severity, w in critical:
        add(w, rule_id, rule_id, severity)

    random.shuffle(payloads)
    # payloads를 섞었으니 manifest와 순서가 깨짐 -> event_id 기준이라 순서 무관, 그대로 둠

    with open("events_10k.jsonl", "w", encoding="utf-8") as f:
        for p in payloads:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")

    with open("c1_chains_10k.jsonl", "w", encoding="utf-8") as f:
        for chain in chains:
            f.write(json.dumps({
                "target_user": chain["target_user"],
                "stages": [s["payload"] for s in chain["stages"]],
            }, ensure_ascii=False) + "\n")
            for stage_name, s in zip(["stage1", "stage2", "stage3"], chain["stages"]):
                manifest.append({"event_id": s["event_id_hint"],
                                  "category": f"C1_{stage_name}",
                                  "expected_rule": "C1" if stage_name == "stage3" else None,
                                  "expected_severity": "Critical" if stage_name == "stage3" else None,
                                  "chain_target_user": chain["target_user"]})

    with open("events_manifest_10k.jsonl", "w", encoding="utf-8") as f:
        for m in manifest:
            f.write(json.dumps(m, ensure_ascii=False) + "\n")

    total = len(payloads) + chain_event_count
    print(f"events_10k.jsonl: {len(payloads)}건")
    print(f"  - 정상(무신호): {len(noise)}")
    print(f"  - Low신호: {len(low_signal)}")
    print(f"  - Medium: {len(medium)}")
    print(f"  - High: {len(high)}")
    print(f"  - Critical(단독): {len(critical)}")
    print(f"c1_chains_10k.jsonl: {len(chains)}세트 ({chain_event_count}건, Critical {len(chains)}건 포함)")
    print(f"전체 이벤트 수: {total}")
    print(f"Critical 합계: {len(critical) + len(chains)} / High: {len(high)} / Medium: {len(medium)}")


if __name__ == "__main__":
    main()
