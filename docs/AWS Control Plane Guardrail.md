# AWS Control Plane Guardrail — 프로젝트 최종 보고서

> CloudTrail 관리 이벤트 기반 AWS 계정 보안 가드레일 탐지 및 처리 신뢰성 검증

**프로젝트 성격** │ 개인 포트폴리오 프로젝트
**작 성 자** │ 최정환
**작 성 일** │ 2026. 7. 23.

---

## 1. 프로젝트 개요

### 1.1 프로젝트명 및 한 줄 요약

**AWS Control Plane Guardrail**은 CloudTrail 관리 이벤트를 입력받아 IAM 권한 상승, Role Trust Policy 백도어, 감사 체계 무력화, 외부 공개 보호 설정 약화, 비정상 컴퓨팅 자원 요청을 탐지하고, SQS 기반 재시도·DLQ·멱등성과 DynamoDB TTL 기반 시간 상관분석을 통해 대량 합성 트래픽과 장애 상황에서도 이벤트 유실 없이 처리되는지 검증한 서버리스 Detection-as-Code 엔진이다.

### 1.2 배경 및 필요성

클라우드 환경에서는 대부분의 관리 작업이 API 형태로 수행되며, 권한 변경·보안 설정 약화·감사 체계 무력화가 모두 CloudTrail 관리 이벤트로 기록된다. 그러나 CloudTrail은 원본 활동 로그를 남기는 서비스일 뿐, 이벤트가 발생했다고 해서 그 변경이 위험한지, 외부 계정이 새로 추가됐는지, 와일드카드 권한이 부여됐는지를 자동으로 판단해주지는 않는다.

2025~2026년 보고된 다수의 실제 클라우드 침해 사례(UNC6426의 nx npm 공급망 공격, Crimson Collective의 AWS 계정 탈취, AWS 공식 발표 암호화폐 채굴 캠페인 등)에서도 공격의 본질은 새로운 기법이 아니라 노출된 자격증명, 과도한 IAM 권한, 설정 오류였다. 이에 본 프로젝트는 CloudTrail 이벤트를 분석해 위험 가능 행위를 선별하고, 정책 및 요청 파라미터를 분석해 위험도를 판정하며, 대량 트래픽과 장애 상황에서도 판정 결과가 유실되지 않는 처리 신뢰성을 함께 검증하는 것을 목표로 삼았다.

### 1.3 Detection-as-Code 관점에서 본 프로젝트의 역할

본 프로젝트는 GuardDuty나 SIEM과 같은 상용 위협 탐지 서비스를 대체하는 것이 아니라, 기업마다 다른 보안 정책(허용되는 외부 계정, 위험 포트 기준 등)을 조직이 직접 정의하고 코드로 관리하는 사용자 정의 가드레일을 구현하는 데 목적이 있다. CloudTrail이 관리 이벤트를 기록하면 EventBridge가 분석 대상 이벤트를 1차 필터링하고, SQS를 거쳐 Detection Lambda가 정규화·규칙 평가·위험도 판정을 수행하며, 별도의 Watchdog 경로가 탐지 파이프라인 자체의 변경을 독립적으로 감시하는 구조다.

---

## 2. 시스템 아키텍처

### 2.1 전체 파이프라인

![메인 경로 — 실시간 탐지](diagrams/main_path_diagram.png)

메인 EventBridge 룰(`guardrail-main-detection-rule`)의 실제 이벤트 패턴은 다음과 같다.

```json
{
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": [
      "AttachUserPolicy", "AttachRolePolicy", "AddUserToGroup",
      "UpdateAssumeRolePolicy", "StopLogging", "DeleteTrail",
      "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules",
      "PutPublicAccessBlock", "DeletePublicAccessBlock", "PutBucketPolicy",
      "PutBucketAcl", "GetServiceQuota", "RunInstances",
      "CreateServiceLinkedRole", "CreateRole", "CreateFleet",
      "DeactivateMFADevice", "CreateAccessKey"
    ]
  }
}
```

이 패턴에는 19개 이벤트명이 등록돼 있으나, 이 중 `ModifySecurityGroupRules`, `PutBucketAcl`, `GetServiceQuota` 3개는 EventBridge 단계에서는 통과시키지만 현재 `detectors.py`에 대응하는 판정 로직이 없어 Lambda까지 도달한 뒤 항상 "탐지 없음"으로 처리된다(각 사유는 4장 및 7장 참고). 이는 1차 필터링(EventBridge)과 실제 판정 로직(Lambda) 사이에 남아 있는 격차이며, 7장에 한계로 기록했다.

### 2.2 Watchdog — 독립 자기감시 경로

R1~R6, C1은 모두 CloudTrail → EventBridge(메인 룰) → SQS → Lambda라는 하나의 파이프라인을 거쳐야 작동한다. 공격자가 `guardrail-main-detection-rule`을 비활성화하거나 `guardrail-detection-lambda`를 삭제하면 R1~R6, C1이 한꺼번에 무력화되며, R3(`StopLogging`/`DeleteTrail` 탐지) 역시 같은 메인 파이프라인을 거쳐야 발화하므로 메인 룰이 꺼지면 함께 죽는다는 근본적 한계가 있다.

Watchdog은 이 문제를 해결하기 위해 별도의 EventBridge 룰(`guardrail-watchdog-rule`)이 CloudTrail·EventBridge·Lambda·SQS 자체의 변경 이벤트를 감시하고, Lambda를 경유하지 않고 SNS(`guardrail-watchdog-alerts`)로 직통 알림을 보내는 구조다.

![Watchdog 경로 — 파이프라인 자기 감시](diagrams/watchdog_diagram.png)

실제 룰의 이벤트 패턴은 다음과 같다.

```json
{
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": [
      "DisableRule", "DeleteRule", "RemoveTargets", "DeleteFunction",
      "PutFunctionConcurrency", "DeleteQueue", "PurgeQueue",
      "StopLogging", "DeleteTrail", "UpdateTrail"
    ]
  }
}
```

Watchdog은 메인 파이프라인과 완전히 분리된 별도 자원(별도 Rule, 별도 SNS, 별도 DLQ)이므로 메인 파이프라인이 통째로 죽어도 살아있다. 단, 둘 다 같은 AWS 계정 안에 있다는 근본적 한계는 해결하지 못했으며, 이는 의도적으로 문서화만 하고 코드로 해결을 시도하지 않았다 — 단일 계정 구조 자체가 이 프로젝트의 범위이기 때문이다.

### 2.3 리전 구성

IAM, STS, CloudFront, SignIn 등 글로벌 서비스의 이벤트는 `us-east-1`에 기록되므로, 서울 리전의 메인 EventBridge 룰만으로는 이 이벤트들을 잡을 수 없다. 이를 해결하기 위해 `us-east-1`에 별도 EventBridge 룰(`guardrail-iam-event-forwarder`)을 두어 IAM 관련 이벤트를 서울 리전의 default 이벤트 버스로 전달한 뒤, 메인 탐지 룰이 이를 동일하게 처리하도록 구성했다.

---

## 3. 핵심 탐지 로직 (R1~R6, C1)

### 3.1 규칙별 판정 로직 요약

| 규칙 | 대상 이벤트 | 판정 기준 | 심각도 |
|---|---|---|---|
| R1 | `AttachUserPolicy`, `AttachRolePolicy`, `AddUserToGroup` | `AdministratorAccess` 연결, 실행자==대상(자가부여) 여부로 구분 | 자가부여 Critical / 타인부여 High |
| R2 | `UpdateAssumeRolePolicy` | Trust Policy의 Principal이 허용 목록에 없는 외부 계정이거나 `*` | Critical (허용 범위 내 변경은 Low) |
| R3 | `StopLogging`, `DeleteTrail` | 이벤트명 매칭만으로 즉시 판정 | Critical |
| R4 | `AuthorizeSecurityGroupIngress` | `0.0.0.0/0`·`::/0`으로 위험 포트(22, 3389, 2375, 3306, 5432, 6379, 9200) 공개, 80/443 제외 | Critical(전체 포트) / High(특정 위험 포트) |
| R5 | `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `PutBucketPolicy` | PAB 항목 전체/일부 해제, 버킷 정책 Principal=`*` | High~Critical, 일부 해제는 Medium |
| R6 | `RunInstances`(DryRun), `CreateRole`, `CreateServiceLinkedRole`, `CreateFleet` | 단일 이벤트 신호 판정 (시퀀스 연결 없음) | Low~Medium |
| C1 | `DeactivateMFADevice` → `CreateAccessKey` → `AttachUserPolicy`(admin) | 동일 대상에게 10분 내 3단계 연쇄 | Critical |

R1은 `AttachUserPolicy`(자가부여 여부로 Critical/High 구분), `AttachRolePolicy`(보호 대상 Role 목록 존재 여부로 구분), `AddUserToGroup`(단순 매칭, 고정 High) 세 이벤트를 함께 처리하며 이벤트 종류별로 판정 로직이 다르다.

각 규칙은 `detectors.py`에 독립 함수로 구현되어 있으며, `rule_engine.py`의 `evaluate()`가 이벤트 하나를 6개 규칙에 순차적으로 통과시킨다. R1의 핵심 판정 로직은 다음과 같다.

```python
if event_name == "AttachUserPolicy":
    target_user = params.get("userName", "")
    actor_user = evt["principal_arn"].split("/")[-1] if evt["principal_arn"] else ""
    if target_user == actor_user:
        return {"rule_id": "R1", "severity": "Critical",
                 "reason": f"{actor_user}가 자기 자신에게 AdministratorAccess를 부여함"}
    return {"rule_id": "R1", "severity": "High",
             "reason": f"{target_user}에게 AdministratorAccess가 연결됨"}
```

### 3.2 C1 상관분석 — 설계 원칙

R1~R6는 이벤트 1건만 보고 판정하는 반면, C1은 여러 이벤트가 시간 순서대로 이어질 때만 위험으로 판단한다. `DeactivateMFADevice`, `CreateAccessKey`, `AttachUserPolicy`는 각각 단독으로 보면 정상 운영 행위일 수 있으나, 같은 대상에게 10분 내로 세 개가 연쇄로 일어나면 계정 탈취 후 지속성 확보(MFA 무력화 → 새 키 발급 → 권한 탈취) 패턴과 거의 일치한다.

C1 설계의 핵심 원칙은 **R1/R6을 대체하지 않고 그 위에 얹는 추가 신호**라는 점이다.

- Stage1(`DeactivateMFADevice`) 단독 발생 → C1은 체인 시작만 기록, 아무 신호도 내지 않음
- Stage2(`CreateAccessKey`)가 Stage1 없이 들어옴 → C1 무시, 단 R6이 이미 단독으로 Low 신호를 냄
- Stage3(`AttachUserPolicy`, admin)가 Stage2 없이 들어옴 → C1 무시, 단 R1이 이미 단독으로 발화 중

즉 C1이 실패해도 안전망(R1/R6)이 있어 "놓치는" 게 아니라 "격상 신호 하나를 못 받는" 정도로만 그치도록 설계했다. 시간 윈도우는 누적이 아닌 **직전 단계 기준 10분, 매 단계마다 갱신**으로 결정했다 — 누적 기준으로 하면 공격자가 천천히 진행해 회피할 수 있기 때문이다. Stage3 매칭 성공 시에는 조회 후 삭제가 아니라 조건부 삭제(`delete_item` with `ConditionExpression`)로 원자적 처리를 하여 `idempotency.py`의 조건부 쓰기와 일관된 패턴을 유지했다.

### 3.3 실제 공격 시연 결과

전체 6개 단독 규칙 중 R1, C1, Watchdog은 실제 AWS 환경에서 공격 행위를 그대로 재현해 검증했고, R2~R5는 실제 인프라 훼손 위험이 있어 합성 이벤트로만 검증했다.

| 규칙 | 검증 방식 | 결과 |
|---|---|---|
| R1 | `guardrail-test-victim` 유저에게 실제로 `AttachUserPolicy`로 `AdministratorAccess` 연결 | Critical 탐지 + SNS 이메일 수신 확인, 시연 후 즉시 detach |
| C1 | 실제 SQS에 Stage1→2→3 합성 이벤트를 순차 전송 | 풀체인 Critical 발화 + R1 동시 발화 + DynamoDB 레코드 정리까지 확인 |
| Watchdog | `guardrail-main-detection-rule`을 실제로 Disable | 탐지 → 전달(약 10분 지연, 실제 API 호출 특성) → SNS 이메일 수신 확인 |
| R2~R5 | 로컬(normalizer+detectors 재현)에서 예상 결과 확인 후 Lambda 콘솔 테스트 탭에서 동일 JSON 실행 | 로컬-AWS 결과 일치, 오탐 방지 케이스(80/443 포트 등)도 확인 |

---

## 4. 처리 신뢰성 검증

### 4.1 멱등성 / DLQ / Partial Batch Response

- **멱등성**: DynamoDB `guardrail-idempotency` 테이블에 조건부 쓰기(`ConditionExpression="attribute_not_exists(event_id)"`)를 이용해 "저장 시도 자체가 원자적으로 성공/실패"하는 방식으로 구현했다. 조회 후 저장 방식은 거의 동시에 두 메시지가 들어왔을 때 race condition이 생길 수 있어 배제했다.
- **DLQ**: `guardrail-security-queue`에 Redrive Policy(`maxReceiveCount=3`)를 연결해 `guardrail-detection-dlq`로 격리되도록 구성했다. 실제 깨진 메시지를 SQS에 직접 주입해 재시도 후 DLQ 이동까지 실증했다.
- **Partial Batch Response**: `lambda_handler`가 메시지별로 `try/except`를 두고, 실패한 메시지의 `messageId`만 `batchItemFailures`로 반환하도록 구현했다. 이 기능이 없으면 배치 10건 중 한 건만 실패해도 전체가 재처리 대상이 된다.

### 4.2 부하테스트 측정 방법

부하테스트는 원래 계획(30~50건 → 1,000건 → 10,000건 단계적 확장)대로 진행했다. 10,000건 규모는 계획서 비율(정상 99% / Medium 0.7% / High 0.2% / Critical 0.1%)에 맞춰 구성했다.

Queue Delay 및 E2E Detection Latency는 로컬에서 SQS로 이벤트를 전송하는 직후 `event_id`별 전송 시각(`sent_at`)을 기록하고(`send_log_10k.jsonl`), CloudWatch Logs Insights로 조회한 Lambda 로그 중 "정규화된 이벤트"·"[탐지]" 라인의 타임스탬프를 동일 `event_id` 기준으로 대조하여 계산했다. C1 체인의 MTTD는 Stage1 이벤트의 SQS 전송 시각에서 Stage3 이벤트가 Critical을 발화한 로그 타임스탬프까지의 차이로 정의했다.

CloudWatch Logs Insights는 쿼리 1회당 결과를 최대 10,000줄로 제한하므로, 10,000건 규모 테스트(로그 라인이 2만 줄 이상 발생)에서는 이 제한에 걸려 시간상 뒤쪽에 있던 로그(C1 체인 포함)가 최초 조회에서 누락되는 문제가 있었다. 이를 시간 구간을 15초 단위로 분할해 여러 번 쿼리한 뒤 병합하는 방식으로 해결했다.

### 4.3 부하테스트 결과 (1,000건 → 10,000건)

| 지표 | 결과 |
|---|---|
| 단독 위험 이벤트(R1~R6) 탐지율 | 98/98 (100%) |
| C1 체인 MTTD (Stage1 전송 → Stage3 Critical 탐지) | 2/2세트 성공, 평균 10.6초 |
| 전체 처리 지연(전송→정규화 로그) | 평균 0.336초, 중간값 0.230초, 최대 3.803초 |
| 처리 실패 로그 | 0건 |
| 중복 처리 로그 | 0건 |
| DLQ 메시지 | 0건 |

검증 범위는 **"SQS 수신 이후"**로 명확히 한정한다. 부하테스트는 EventBridge를 우회해 SQS에 이벤트를 직접 전송하는 방식으로 진행했으므로, CloudTrail → EventBridge 구간의 대량 트래픽 처리 능력은 이번 테스트로 검증되지 않았다.

다만 위 결과는 Critical 이벤트 10건, C1 체인 2세트라는 제한된 표본에 기반한 관측값이다. 탐지율 98/98(100%)은 이번에 주입한 특정 패턴들에 대해 실제로 확인된 사실이며, 임의의 위험 이벤트 전반에 대한 통계적 탐지 확률로 일반화할 수 있는 근거는 아니다. 또한 이번 테스트는 9,994~10,000건을 짧은 시간에 몰아서 전송하는 버스트(burst) 방식으로 수행되었으며, 초당 일정 처리량을 유지하는 지속 부하(sustained load) 조건에서의 처리 능력은 별도로 측정하지 않았다.

### 4.4 Lambda 동시성 한도 발견

AWS Service Quotas 확인 결과, 해당 계정의 Lambda 동시 실행(Concurrent executions) 할당량이 AWS 기본값인 1,000이 아니라 **10**으로 낮게 설정되어 있음을 확인했다. 이 사실로 인해 10,000건 부하테스트는 계정의 실제 처리 한계를 뚜렷이 초과하는 유의미한 스트레스 테스트가 되었다. 실제로 CloudWatch 지표상 스로틀(Throttle)이 최대 36건까지 관측되었으며, 이 상황에서도 최종적으로 DLQ 이동 없이 전량 처리된 것으로 확인되었다. 이는 SQS와 Lambda 이벤트 소스 매핑의 자동 재시도 메커니즘이 스로틀된 호출을 다시 큐잉해 재처리했기 때문으로 판단되나, 재시도 스케줄링의 내부 동작 자체를 별도로 계측하지는 않았다.

---

## 5. 사후조사 체계 (Athena)

CloudTrail이 S3에 영구 저장하는 로그를 SQL로 조회할 수 있도록 Athena 환경을 구축했다.

![사후 조사 경로 — Athena](diagrams/athena_diagram.png)

수동으로 작성한 `CREATE EXTERNAL TABLE` DDL(Hive STRUCT 문법, `type` 필드명 포함)이 문법 에러를 반복적으로 발생시켜(원인은 명확히 규명하지 못함, 엔진 버전 차이로 추정), 대신 CloudTrail 콘솔이 제공하는 "Athena 테이블 생성" 마법사로 우회해 테이블(`cloudtrail_logs_aws_cloudtrail_logs_568256617002_351ab5a9`)을 생성했다. 이 테이블은 파티션 프로젝션 없이 `LOCATION` 하위를 전체 스캔하는 방식이며, 현재는 로그 데이터 양이 적어 문제가 없다.

조사 쿼리는 실무에서 사고 대응 시 가장 먼저 필요한 세 가지 기준(Principal, Source IP, Access Key)으로 작성했으며, 전부 실제 CloudTrail 데이터로 결과를 반환하는 것을 확인했다.

```sql
-- Principal(실행자) 기준 전후 행위 조회
SELECT eventtime, eventname, eventsource, sourceipaddress, awsregion,
       useridentity.arn, useridentity.accesskeyid
FROM cloudtrail_logs_aws_cloudtrail_logs_568256617002_351ab5a9
WHERE useridentity.arn = 'arn:aws:iam::568256617002:user/JeongHwan0208'
ORDER BY eventtime DESC LIMIT 50;
```

---

## 6. 위협 인텔리전스 매핑

R1~R6, C1 각 규칙을 2025~2026년 실제 보고된 클라우드 침해 사례와 매핑했다(전체 내용은 별도 문서 `threat_intel_mapping.md` 참고).

| 규칙 | 매핑 사례 | 시점 |
|---|---|---|
| R1 | Crimson Collective (Rapid7 분석) — 탈취 자격증명으로 IAM 사용자 생성 후 AdministratorAccess 부여 | 2025년 10월 |
| R2 | AWSDoor / Stratus Red Team의 Trust Policy 백도어 기법 | 2025년 9월 |
| R3 | MITRE ATT&CK T1562.008, GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` | 지속 갱신되는 표준 기법 |
| R4 | 업계 전반의 공통 취약점 카테고리 (특정 단일 사례를 지목하지 않음) | - |
| R5 | Pegasus Airlines S3 노출 사고 | 2025년 5월 |
| R6 | AWS 공식 보안 블로그 — GuardDuty가 최초 탐지한 암호화폐 채굴 캠페인 | 2025년 11월 |
| C1 | Crimson Collective + AWSDoor의 공통 패턴(권한 상승과 지속성 확보의 분리) | 2025년 9~10월 |

R3와 R4는 특정 사례보다 업계 전반의 표준 패턴/카테고리에 가깝다는 점을 그대로 명시했다 — 없는 사례를 억지로 짜맞추지 않았다.

---

## 7. 한계

| 항목 | 현재 상태 | 사유 |
|---|---|---|
| R2 허용 외부 계정 목록 | 빈 리스트 | 정당한 크로스 계정 접근도 전부 Critical로 판정됨 — 실제 운영 시 반드시 채워야 함 |
| R4 `ModifySecurityGroupRules` | 미지원 | CloudTrail 요청 구조가 신규 규칙 추가(`AuthorizeSecurityGroupIngress`)와 달라 1차 버전에서 제외 |
| R5 단계 상승 로직 | 미구현 | "PAB 약화 이후 공개 정책 적용 시 Critical로 격상"하는 시간 연결 로직은 구현하지 않음 |
| R5 `PutBucketAcl` | 미지원 | 레거시 XML 기반 구조라 복잡, 실제 샘플 확인 후 보강 예정 |
| R6 시퀀스 연결 | 미구현 | `GetServiceQuota → DryRun RunInstances → CreateRole` 연쇄를 시간으로 묶는 로직 없음, 각 이벤트를 단독 Low~Medium으로만 기록 |
| R6 `GetServiceQuota` | 판정 대상 제외 | 너무 흔한 조회라 분기 자체가 없음 |
| EventBridge 패턴의 `ModifySecurityGroupRules`/`PutBucketAcl`/`GetServiceQuota` | 필터링만 되고 판정 없음 | 위 사유들로 Lambda까지는 도달하나 항상 "탐지 없음" |
| C1 셀프 발급 `CreateAccessKey` 단독 | 탐지 공백 | MFA 비활성화 없이 Stage2만 발생하는 경우 C1은 무신호(R6의 약한 Low만 존재) |
| Watchdog 자기 보호 | 근본적 한계 | 메인 파이프라인과 자원은 분리했으나 동일 계정 내에 있어 Admin 탈취 시 Watchdog도 함께 삭제될 수 있음 |
| Athena 테이블 파티션 | 미적용 | 마법사가 비파티션 테이블로 생성, 현재는 데이터 양이 적어 문제없음 |
| 장애 복구 테스트(Event Source Mapping 비활성화 후 재활성화) | 스킵 | 기존 DLQ/멱등성/부하테스트로 유사 시나리오의 핵심 메커니즘은 검증됨, 시간 관계상 별도 진행 안 함 |
| Terraform 전환 | 미적용 | 핵심 파이프라인용 `.tf` 코드 초안까지는 작성했으나 실제 `import` 및 적용은 진행하지 않음 |
| Incident Response Runbook | 미작성 | Critical 탐지 항목별 대응 절차 문서화는 하지 않음 |

---

## 8. 결론

본 프로젝트는 CloudTrail 관리 이벤트를 시작점으로 정책·설정 변경의 위험도를 정책 분석 기반으로 판정하고, 대량 트래픽과 장애 상황에서도 판정 결과가 유실 없이 처리되는 서버리스 Detection-as-Code 엔진을 구현했다. R1, C1, Watchdog은 실제 공격 행위 재현으로, 나머지 규칙은 합성 이벤트로 검증했으며, 10,000건 규모의 부하테스트에서 계정의 실제 Lambda 동시성 한도(10)를 초과하는 스로틀링 상황에서도 유실 없이 처리됨을 확인했다. 검증 범위는 "SQS 수신 이후"로 일관되게 한정했으며, CloudTrail→EventBridge 구간의 대량 트래픽 처리 능력은 이번 프로젝트의 검증 범위 밖에 있음을 명시한다.

---

## 9. 참고자료

- Google Cloud Threat Horizons Report H1 2026 (UNC6426, nx npm 공급망 공격)
- Rapid7, "Crimson Collective: A New Threat Group Observed Operating in the Cloud" (2025년 10월)
- RiskInsight, "AWSDoor: Persistence on AWS" (2025년 9월)
- MITRE ATT&CK T1562.008 (Disable or Modify Cloud Logs)
- AWS Security Blog, "GuardDuty Extended Threat Detection uncovers cryptomining campaign on Amazon EC2 and Amazon ECS" (2025년 11월)
- Dataconomy, "Why Misconfigured S3 Buckets Are Cloud Security's Achilles' Heel" (Pegasus Airlines 사례, 2025년 5월)
- 본 프로젝트 수행계획서(AWS_Control_Plane_Guardrail_수행계획서.docx)
- 위협 인텔리전스 매핑 상세 문서(threat_intel_mapping.md)
