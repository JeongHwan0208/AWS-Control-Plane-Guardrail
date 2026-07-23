import argparse
import json
import re
import time
import datetime
import statistics
import boto3

EVENT_ID_RE = re.compile(r"event_id=([a-f0-9\-]+)")
DETECT_RE = re.compile(r"\[탐지\] event_id=([a-f0-9\-]+) (\S+) - (\S+) -")
NO_DETECT_RE = re.compile(r"\[탐지 없음\] event_id=([a-f0-9\-]+)")
NORMALIZED_RE = re.compile(r"정규화된 이벤트: event_id=([a-f0-9\-]+)")
DUP_RE = re.compile(r"\[중복\] event_id=([a-f0-9\-]+)")
FAIL_RE = re.compile(r"\[처리 실패\] messageId=(\S+)")


def parse_time(s, tz_offset_hours):
    dt = datetime.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    tz = datetime.timezone(datetime.timedelta(hours=tz_offset_hours))
    dt = dt.replace(tzinfo=tz)
    return int(dt.timestamp())


def run_logs_insights(client, log_group, start_time, end_time, chunk_seconds=15):
    """CloudWatch Logs Insights는 쿼리당 결과를 최대 10,000줄로 강제 제한하므로,
    대량 로그(10,000건 테스트 시 2만 줄 이상)를 전부 받으려면 시간 구간을 잘게
    쪼개서 여러 번 쿼리하고 합쳐야 한다."""
    query = """
    fields @timestamp, @message
    | filter @message like /event_id=/ or @message like /처리 실패/
    | sort @timestamp asc
    | limit 10000
    """

    all_results = []
    cur = start_time
    chunk_idx = 0
    while cur < end_time:
        chunk_end = min(cur + chunk_seconds, end_time)
        resp = client.start_query(
            logGroupName=log_group,
            startTime=cur,
            endTime=chunk_end,
            queryString=query,
        )
        query_id = resp["queryId"]

        while True:
            result = client.get_query_results(queryId=query_id)
            status = result["status"]
            if status in ("Complete", "Failed", "Cancelled"):
                break
            time.sleep(1)

        if status != "Complete":
            raise RuntimeError(f"Logs Insights 쿼리 실패 (구간 {chunk_idx}): status={status}")

        chunk_idx += 1
        n = len(result["results"])
        if n >= 10000:
            print(f"  [경고] 구간 {chunk_idx}({chunk_seconds}초)에서 10,000줄 꽉 참 — chunk_seconds를 더 줄여야 함")
        all_results.extend(result["results"])
        cur = chunk_end

    return all_results


def to_epoch_ms(ts_str):
    # CloudWatch Logs Insights @timestamp 형식: "2026-07-23 05:37:12.156"
    dt = datetime.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
    dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-group", default="/aws/lambda/guardrail-detection-lambda")
    parser.add_argument("--region", default="ap-northeast-2")
    parser.add_argument("--start-time", required=True, help="예: '2026-07-23 14:36:00' (KST 기준 아님, 로컬 시각 그대로 UTC로 취급되니 아래 --tz-offset-hours 참고)")
    parser.add_argument("--end-time", required=True)
    parser.add_argument("--tz-offset-hours", type=int, default=9,
                         help="입력한 시각이 KST(UTC+9)라고 가정하고 UTC로 변환. 기본 9 (한국시간)")
    parser.add_argument("--chunk-seconds", type=int, default=15,
                         help="Logs Insights 쿼리를 나눌 시간 구간(초). 결과가 10,000줄에 자꾸 꽉 차면 더 줄일 것")
    args = parser.parse_args()

    start_epoch = parse_time(args.start_time, args.tz_offset_hours)
    end_epoch = parse_time(args.end_time, args.tz_offset_hours)

    logs_client = boto3.client("logs", region_name=args.region)

    print(f"CloudWatch Logs Insights 쿼리 실행 중... ({args.log_group})")
    rows = run_logs_insights(logs_client, args.log_group, start_epoch, end_epoch,
                              chunk_seconds=args.chunk_seconds)
    print(f"  {len(rows)}건의 로그 라인 조회됨")

    normalized_at = {}   # event_id -> epoch(UTC, float)
    detected_at = {}     # event_id -> (epoch, rule_id, severity)
    no_detect_ids = set()
    duplicate_ids = set()
    fail_count = 0

    for row in rows:
        fields = {f["field"]: f["value"] for f in row}
        ts_str = fields.get("@timestamp", "")
        msg = fields.get("@message", "")
        if not ts_str:
            continue
        ts = to_epoch_ms(ts_str)

        m = DETECT_RE.search(msg)
        if m:
            eid, rule_id, severity = m.groups()
            # 여러 규칙이 동시에 뜨는 이벤트(예: R1+C1)는 가장 먼저 찍힌 것만 기록
            if eid not in detected_at:
                detected_at[eid] = (ts, rule_id, severity)
            continue

        m = NO_DETECT_RE.search(msg)
        if m:
            no_detect_ids.add(m.group(1))
            continue

        m = DUP_RE.search(msg)
        if m:
            duplicate_ids.add(m.group(1))
            continue

        m = NORMALIZED_RE.search(msg)
        if m:
            normalized_at[m.group(1)] = ts
            continue

        if FAIL_RE.search(msg):
            fail_count += 1

    # send_log_10k.jsonl 로드
    send_log = {}
    with open("send_log_10k.jsonl", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            send_log[rec["event_id"]] = rec["sent_at"]

    # manifest 로드
    manifest = {}
    with open("events_manifest_10k.jsonl", encoding="utf-8") as f:
        for line in f:
            m = json.loads(line)
            manifest[m["event_id"]] = m

    # 1) 처리 지연 (전송 → 정규화 로그) 전체 이벤트 대상
    processing_delays = []
    for eid, sent_at in send_log.items():
        if eid in normalized_at:
            processing_delays.append(normalized_at[eid] - sent_at)

    # 2) 위험 이벤트 E2E Detection Latency
    risk_latencies = {}
    detected_count = 0
    expected_risk_ids = [eid for eid, m in manifest.items()
                          if m["category"] not in ("noise",) and not m["category"].startswith("C1_stage1") and not m["category"].startswith("C1_stage2")]
    # 단독 위험(R1~R6)만 우선 집계 (C1은 체인 전체로 별도 계산)
    single_risk_ids = [eid for eid, m in manifest.items()
                        if m["expected_rule"] in ("R1", "R2", "R3", "R4", "R5", "R6")]

    for eid in single_risk_ids:
        if eid in send_log and eid in detected_at:
            latency = detected_at[eid][0] - send_log[eid]
            risk_latencies.setdefault(manifest[eid]["expected_rule"], []).append(latency)
            detected_count += 1

    # 3) C1 MTTD (stage1 전송 → stage3 탐지)
    chain_targets = {}
    for eid, m in manifest.items():
        tu = m.get("chain_target_user")
        if tu:
            chain_targets.setdefault(tu, {})[m["category"]] = eid

    mttd_list = []
    c1_detected = 0
    for target_user, stages in chain_targets.items():
        stage1_id = stages.get("C1_stage1")
        stage3_id = stages.get("C1_stage3")
        if not stage1_id or not stage3_id:
            continue
        if stage1_id in send_log and stage3_id in detected_at:
            mttd = detected_at[stage3_id][0] - send_log[stage1_id]
            mttd_list.append((target_user, mttd))
            c1_detected += 1

    # ------------------------------------------------------------------
    # 결과 출력
    # ------------------------------------------------------------------
    print("\n" + "=" * 60)
    print("전체 처리 지연 (전송 → 정규화 로그 시각)")
    if processing_delays:
        print(f"  건수: {len(processing_delays)}")
        print(f"  평균: {statistics.mean(processing_delays):.3f}초")
        print(f"  중간값: {statistics.median(processing_delays):.3f}초")
        print(f"  최대: {max(processing_delays):.3f}초")
    else:
        print("  데이터 없음 (send_log_10k.jsonl과 로그 event_id가 매칭 안 됨)")

    print("\n" + "=" * 60)
    print(f"단독 위험 이벤트(R1~R6) 탐지율: {detected_count}/{len(single_risk_ids)}")
    for rule_id, lats in sorted(risk_latencies.items()):
        print(f"  {rule_id}: {len(lats)}건, 평균 지연 {statistics.mean(lats):.3f}초, 최대 {max(lats):.3f}초")

    print("\n" + "=" * 60)
    print(f"C1 체인 MTTD (Stage1 전송 → Stage3 Critical 탐지): {c1_detected}/{len(chain_targets)}세트")
    for target_user, mttd in mttd_list:
        print(f"  {target_user}: {mttd:.1f}초")
    if mttd_list:
        avg_mttd = statistics.mean([m for _, m in mttd_list])
        print(f"  평균 MTTD: {avg_mttd:.1f}초")

    print("\n" + "=" * 60)
    print(f"[처리 실패] 로그 건수: {fail_count} (DLQ 이동 여부는 콘솔에서 별도 확인 필요)")
    print(f"[중복] 로그 건수: {len(duplicate_ids)} (재전송/재시도로 인한 정상적인 멱등성 동작)")


if __name__ == "__main__":
    main()
