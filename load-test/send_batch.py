import argparse
import json
import time
import boto3


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def send_main_batch(sqs, queue_url, events, send_log):
    sent = 0
    for i in range(0, len(events), 10):
        chunk = events[i:i + 10]
        entries = [{"Id": str(idx), "MessageBody": json.dumps(p, ensure_ascii=False)}
                   for idx, p in enumerate(chunk)]
        t_sent = time.time()
        resp = sqs.send_message_batch(QueueUrl=queue_url, Entries=entries)

        failed = resp.get("Failed", [])
        if failed:
            print(f"  [경고] 배치 {i//10} 중 {len(failed)}건 전송 실패: {failed}")

        for payload in chunk:
            event_id = payload["detail"]["eventID"]
            send_log.write(json.dumps({"event_id": event_id, "sent_at": t_sent, "batch": "main"},
                                       ensure_ascii=False) + "\n")

        sent += len(chunk)
        if sent % 500 == 0:
            print(f"  {sent}/{len(events)}건 전송됨")

    return sent


def send_c1_chains(sqs, queue_url, chains, send_log, gap_seconds=5):
    for chain in chains:
        target_user = chain["target_user"]
        print(f"  C1 체인 전송: target_user={target_user}")
        for stage_name, payload in zip(["stage1", "stage2", "stage3"], chain["stages"]):
            t_sent = time.time()
            sqs.send_message(QueueUrl=queue_url, MessageBody=json.dumps(payload, ensure_ascii=False))
            event_id = payload["detail"]["eventID"]
            send_log.write(json.dumps({"event_id": event_id, "sent_at": t_sent,
                                        "batch": f"c1_{target_user}_{stage_name}"}, ensure_ascii=False) + "\n")
            print(f"    {stage_name} 전송 완료 (event_id={event_id})")
            if stage_name != "stage3":
                time.sleep(gap_seconds)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--queue-url", required=True)
    parser.add_argument("--region", default="ap-northeast-2")
    parser.add_argument("--c1-gap-seconds", type=int, default=5)
    args = parser.parse_args()

    sqs = boto3.client("sqs", region_name=args.region)

    main_events = load_jsonl("events_10k.jsonl")
    chains = load_jsonl("c1_chains_10k.jsonl")

    with open("send_log_10k.jsonl", "w", encoding="utf-8") as send_log:
        print(f"메인 큐 전송 시작: {len(main_events)}건")
        send_main_batch(sqs, args.queue_url, main_events, send_log)

        print(f"\nC1 체인 전송 시작: {len(chains)}세트")
        send_c1_chains(sqs, args.queue_url, chains, send_log, gap_seconds=args.c1_gap_seconds)

    print("\n전송 완료. send_log_10k.jsonl에 전송 시각 기록됨.")


if __name__ == "__main__":
    main()
