import time
import boto3
from botocore.exceptions import ClientError
from config import IDEMPOTENCY_TABLE_NAME, IDEMPOTENCY_TTL_SECONDS

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(IDEMPOTENCY_TABLE_NAME)


def is_first_time(event_id):
    """event_id 최초 처리 여부 체크 (조건부 쓰기 기반)"""
    if not event_id:
        return True

    expires_at = int(time.time()) + IDEMPOTENCY_TTL_SECONDS

    try:
        table.put_item(
            Item={"event_id": event_id, "expires_at": expires_at},
            ConditionExpression="attribute_not_exists(event_id)",
        )
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
