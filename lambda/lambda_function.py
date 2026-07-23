import json
import boto3
from normalizer import normalize_event
from rule_engine import evaluate
from idempotency import is_first_time
from correlation import check_chain
from config import SNS_TOPIC_ARN

sns = boto3.client("sns")


def publish_alert(results, normalized):
    for r in results:
        subject = f"[{r['severity']}] {r['rule_id']} 탐지 — {normalized['event_name']}"
        message = (
            f"규칙: {r['rule_id']}\n"
            f"심각도: {r['severity']}\n"
            f"사유: {r['reason']}\n"
            f"이벤트: {normalized['event_name']}\n"
            f"실행자: {normalized['principal_arn']}\n"
            f"계정: {normalized['account_id']}\n"
            f"리전: {normalized['region']}\n"
            f"시각: {normalized['event_time']}\n"
            f"소스IP: {normalized['source_ip']}\n"
        )
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )
        print(f"[SNS 발행] {subject}")


def lambda_handler(event, context):
    records = event.get("Records", [])
    print(f"수신된 메시지 개수: {len(records)}")

    batch_item_failures = []

    for record in records:
        message_id = record.get("messageId")
        try:
            raw_event = json.loads(record.get("body", "{}"))
            normalized = normalize_event(raw_event)

            if not is_first_time(normalized["event_id"]):
                print(f"[중복] event_id={normalized['event_id']} 이미 처리됨 — 건너뜀")
                continue

            print(f"정규화된 이벤트: event_id={normalized['event_id']} "
                  f"name={normalized['event_name']} by {normalized['principal_arn']}")

            results = evaluate(normalized)
            chain_result = check_chain(normalized)
            if chain_result:
                results.append(chain_result)

            if results:
                for r in results:
                    print(f"[탐지] event_id={normalized['event_id']} "
                          f"{r['rule_id']} - {r['severity']} - {r['reason']}")
                publish_alert(results, normalized)
            else:
                print(f"[탐지 없음] event_id={normalized['event_id']} 매칭되는 규칙 없음")

        except Exception as e:
            print(f"[처리 실패] messageId={message_id} 에러={e}")
            batch_item_failures.append({"itemIdentifier": message_id})

    return {"batchItemFailures": batch_item_failures}