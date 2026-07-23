import time
import boto3
from botocore.exceptions import ClientError
from config import CORRELATION_TABLE_NAME, CORRELATION_WINDOW_SECONDS, ADMIN_POLICY_ARN

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(CORRELATION_TABLE_NAME)

STAGE1_EVENTS = {"DeactivateMFADevice"}
STAGE2_EVENTS = {"CreateAccessKey"}
STAGE3_EVENTS = {"AttachUserPolicy"}


def _extract_target_user(evt):
    user_name = evt["request_parameters"].get("userName")
    if user_name:
        return user_name
    principal_arn = evt.get("principal_arn") or ""
    return principal_arn.split("/")[-1] if principal_arn else None


def check_chain(evt):
    """C1: MFA 비활성화 → AccessKey 발급 → 관리자 정책 연결 (10분 내 연쇄 시 Critical)"""
    event_name = evt["event_name"]
    target_user = _extract_target_user(evt)
    if not target_user:
        return None

    chain_key = f"{evt['account_id']}#{target_user}"
    now = int(time.time())

    if event_name in STAGE1_EVENTS:
        table.put_item(Item={
            "chain_key": chain_key, "stage": 1,
            "last_event_time": now,
            "expires_at": now + CORRELATION_WINDOW_SECONDS,
        })
        return None

    if event_name in STAGE2_EVENTS:
        try:
            table.update_item(
                Key={"chain_key": chain_key},
                UpdateExpression="SET stage = :s2, last_event_time = :now, expires_at = :exp",
                ConditionExpression="stage = :s1 AND last_event_time > :win",
                ExpressionAttributeValues={
                    ":s1": 1, ":s2": 2, ":now": now,
                    ":exp": now + CORRELATION_WINDOW_SECONDS,
                    ":win": now - CORRELATION_WINDOW_SECONDS,
                },
            )
        except ClientError as e:
            if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        return None

    if event_name in STAGE3_EVENTS:
        if evt["request_parameters"].get("policyArn") != ADMIN_POLICY_ARN:
            return None
        try:
            table.delete_item(
                Key={"chain_key": chain_key},
                ConditionExpression="stage = :s2 AND last_event_time > :win",
                ExpressionAttributeValues={":s2": 2, ":win": now - CORRELATION_WINDOW_SECONDS},
            )
        except ClientError as e:
            if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return None
            raise
        return {"rule_id": "C1", "severity": "Critical",
                 "reason": f"{target_user} 대상 MFA 비활성화→AccessKey 발급→관리자 정책 연결이 10분 내 연쇄 발생 (계정 탈취 후 지속성 확보 패턴)"}

    return None
