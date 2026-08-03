# AWS Control Plane Guardrail

## Overview

개인 포트폴리오 프로젝트입니다.

CloudTrail 관리 이벤트를 입력받아 **IAM 권한 상승, Role Trust Policy 백도어, 감사 체계 무력화, 외부 공개 보호 설정 약화, 비정상 컴퓨팅 자원 요청**을 탐지하고, SQS 기반 재시도·DLQ·멱등성과 DynamoDB TTL 기반 시간 상관분석을 통해 **대량 트래픽과 장애 상황에서도 이벤트가 유실 없이 처리되는지**를 실제로 검증한 서버리스 Detection-as-Code 엔진입니다.

GuardDuty나 SIEM 같은 상용 위협 탐지 서비스를 대체하는 것이 아니라, 조직마다 다른 보안 정책(허용되는 외부 계정, 위험 포트 기준 등)을 직접 코드로 정의·관리하는 **사용자 정의 가드레일**을 구현하는 데 목적을 두었습니다.

---

## Project Info

| 항목 | 내용 |
| --- | --- |
| 유형 | 개인 포트폴리오 프로젝트 |
| 프로젝트명 | CloudTrail 관리 이벤트 기반 AWS 계정 보안 가드레일 탐지 및 처리 신뢰성 검증 |
| 수행 기간 | 2026.06.22 ~ 2026.07.23 |
| 역할 | 기획 · 설계 · 구현 · 검증 전 과정 단독 수행 |
| 주요 담당 | 탐지 파이프라인 설계, Lambda 규칙 엔진(R1~R6, C1) 구현, 처리 신뢰성(멱등성/DLQ/Partial Batch Response) 구현, 실제 공격 시연, 부하테스트(1,000건→10,000건), Athena 사후조사 경로 구축, 위협 인텔리전스 매핑 |

---

## Project Goal

클라우드 환경에서는 대부분의 관리 작업이 API 형태로 수행되며, 권한 변경·보안 설정 약화·감사 체계 무력화가 모두 CloudTrail 관리 이벤트로 기록됩니다. 그러나 CloudTrail은 원본 활동 로그를 남기는 서비스일 뿐, 그 변경이 위험한지는 자동으로 판단해주지 않습니다.

2025~2026년 보고된 실제 클라우드 침해 사례(UNC6426의 nx npm 공급망 공격, Crimson Collective의 AWS 계정 탈취, AWS가 직접 공개한 암호화폐 채굴 캠페인 등)에서도 공격의 본질은 새로운 기법이 아니라 노출된 자격증명·과도한 IAM 권한·설정 오류였습니다. 이 프로젝트는 이러한 실제 사례를 참고해, CloudTrail 이벤트를 정책 분석 기반으로 위험도를 판정하고, 그 판정 결과가 대량 트래픽·장애 상황에서도 유실되지 않는지를 함께 검증하는 것을 목표로 했습니다.

| 목표 | 설명 |
| --- | --- |
| 이벤트 정규화 | 서로 다른 구조의 CloudTrail 이벤트를 공통 객체로 변환해 규칙이 일관된 기준으로 동작하도록 함 |
| 정책 기반 위험도 판정 | 이벤트명 매칭이 아니라 IAM 정책·Trust Policy·Security Group·S3 설정 등 실제 파라미터를 분석해 판정 |
| 시간 기반 상관분석 | 개별로는 위험도가 낮은 이벤트가 짧은 시간 내 연쇄로 발생하는 패턴(자격증명 지속성 확보)을 포착 |
| 파이프라인 자기 감시 | 탐지 파이프라인 자체가 공격받아 무력화되는 상황을 별도 경로로 감시 |
| 처리 신뢰성 검증 | 대량 합성 트래픽과 장애 주입 상황에서도 이벤트 유실이 없는지 실측 |
| 사후조사 지원 | 탐지 이후 특정 Principal·IP·Access Key의 전후 행위를 SQL로 조회 |

---

## Architecture

### Main Detection Path — 실시간 탐지 경로

![메인 경로 — 실시간 탐지](docs/diagrams/main_path_diagram.png)

CloudTrail이 관리 이벤트를 기록하면 EventBridge가 R1~R6·C1 대상 이벤트를 1차 필터링해 SQS로 전달하고, Lambda가 정규화 → 규칙 평가 → 멱등성 검사 → 상관분석 순으로 처리한 뒤 High/Critical 이벤트만 SNS로 알립니다. 처리 실패는 SQS로 재시도되고, 재시도 한도를 넘긴 메시지는 DLQ로 격리됩니다. 멱등성·상관분석 상태는 DynamoDB에 TTL과 함께 저장됩니다.

IAM·STS 같은 글로벌 서비스 이벤트는 `us-east-1`에도 기록되므로, 별도 EventBridge 룰이 이를 서울 리전 default 버스로 전달해 메인 경로가 동일하게 처리하도록 구성했습니다.

### Watchdog Path — 파이프라인 자기 감시

![Watchdog 경로 — 파이프라인 자기 감시](docs/diagrams/watchdog_diagram.png)

메인 경로(CloudTrail→EventBridge→SQS→Lambda)가 공격받아 통째로 무력화되면 R1~R6, C1이 한꺼번에 죽는 문제를 해결하기 위한 독립 경로입니다. CloudTrail·EventBridge·Lambda·SQS 자체의 변경 이벤트(룰 비활성화, 함수 삭제, 큐 삭제 등)를 별도 EventBridge 룰이 감시하고, Lambda를 거치지 않고 SNS로 직통 알림을 보냅니다. 전달 실패 시에는 별도 DLQ에 보존됩니다. 메인 파이프라인과 완전히 분리된 자원(별도 Rule, 별도 SNS, 별도 DLQ)이라 메인 경로가 죽어도 살아있지만, 두 경로가 같은 AWS 계정 안에 있다는 근본적 한계는 남아 있습니다.

### Post-Incident Investigation Path — Athena 사후조사 경로

![사후 조사 경로 — Athena](docs/diagrams/athena_diagram.png)

CloudTrail이 S3에 영구 저장하는 로그를 Athena로 SQL 조회할 수 있게 구성한 경로입니다. 탐지 이후 특정 Principal·Source IP·Access Key를 기준으로 전후 행위를 조회하는 쿼리 3종을 작성했고, 실제 CloudTrail 데이터로 결과를 반환하는 것까지 확인했습니다.

![CloudTrail 콘솔 Athena 테이블 생성 성공](docs/evidence/athena_table_created.png)

*CloudTrail 콘솔의 "Athena 테이블 생성" 마법사로 테이블 생성 성공 확인.*

![Athena 쿼리 실행 결과 — 실제 CloudTrail 데이터](docs/evidence/athena_query_result_sample.png)

*Athena 쿼리 실행 결과 — 실제 CloudTrail 이벤트가 정상 조회됨.*

---

## Detection Rules

| 규칙 | 대상 이벤트 | 판정 기준 | 심각도 |
| --- | --- | --- | --- |
| R1 | AttachUserPolicy, AttachRolePolicy, AddUserToGroup | AdministratorAccess 연결, 실행자==대상(자가부여) 여부로 구분 | 자가부여 Critical / 타인부여 High |
| R2 | UpdateAssumeRolePolicy | Trust Policy의 Principal이 허용 목록에 없는 외부 계정이거나 `*` | Critical |
| R3 | StopLogging, DeleteTrail | 이벤트명 매칭만으로 즉시 판정 | Critical |
| R4 | AuthorizeSecurityGroupIngress | `0.0.0.0/0`·`::/0`으로 위험 포트 공개, 80/443 제외 | Critical / High |
| R5 | PutPublicAccessBlock, DeletePublicAccessBlock, PutBucketPolicy | PAB 항목 전체/일부 해제, 버킷 정책 Principal=`*` | High~Critical |
| R6 | RunInstances(DryRun), CreateRole, CreateServiceLinkedRole, CreateFleet | 단일 이벤트 신호 판정 | Low~Medium |
| C1 | DeactivateMFADevice → CreateAccessKey → AttachUserPolicy(admin) | 동일 대상에게 10분 내 3단계 연쇄 | Critical |

C1은 R1/R6을 대체하지 않고 그 위에 얹는 추가 신호로 설계했습니다 — 상관분석이 실패해도 단독 규칙이 안전망 역할을 하도록 한 것이 핵심 설계 결정입니다.

---

## Verification

전체 규칙 중 **R1, C1, Watchdog은 실제 AWS 환경에서 공격 행위를 그대로 재현**해 검증했고, **R2~R5는 실제 인프라 훼손 위험이 있어 합성 이벤트로만 검증**했습니다.

| 규칙 | 검증 방식 | 결과 |
| --- | --- | --- |
| R1 | 테스트 유저에게 실제로 AttachUserPolicy로 AdministratorAccess 연결 | Critical 탐지 + SNS 이메일 수신 확인 |
| C1 | 실제 SQS에 Stage1→2→3 합성 이벤트를 순차 전송 | 풀체인 Critical 발화 + R1 동시 발화 + DynamoDB 레코드 정리까지 확인 |
| Watchdog | 메인 탐지 룰을 실제로 Disable | 탐지 → 전달 → SNS 이메일 수신 확인 |
| R2~R5 | 로컬 재현 후 Lambda 콘솔에서 동일 이벤트 실행 | 로컬-AWS 결과 일치, 오탐 방지 케이스(80/443 포트 등)도 확인 |

![R1 자가부여 Critical + C1 체인 완성 Critical 동시 발화 실제 로그](docs/evidence/r1_c1_detection_log.png)

*CloudWatch Logs — Stage3(AttachUserPolicy) 이벤트에서 R1(자가부여)과 C1(체인 완성)이 동시에 Critical로 발화하고, SNS 알림이 각각 발행된 실제 로그.*

---

## Reliability & Load Test

- **멱등성**: DynamoDB 조건부 쓰기(`ConditionExpression`)로 "저장 시도 자체가 원자적으로 성공/실패"하는 방식 구현
- **DLQ**: Redrive Policy(`maxReceiveCount=3`)로 재시도 후 격리, 실제 깨진 메시지 주입해 DLQ 이동까지 실증
- **Partial Batch Response**: 배치 처리 중 일부 메시지만 실패해도 나머지는 정상 처리되도록 구현

| 지표 | 결과 |
| --- | --- |
| 단독 위험 이벤트(R1~R6) 탐지율 | 98/98 |
| C1 체인 MTTD | 2/2세트 성공, 평균 10.6초 |
| 처리 실패 / 중복 처리 / DLQ 메시지 | 0건 |

계정의 Lambda 동시 실행 한도가 AWS 기본값(1,000)이 아니라 10으로 설정되어 있음을 Service Quotas에서 확인했고, 10,000건 부하테스트에서 이 한도를 실제로 초과하는 스로틀링(최대 36건) 상황에서도 유실 없이 처리됨을 확인했습니다.

![AWS Service Quotas — Lambda 동시 실행 할당량 10](docs/evidence/service_quotas_concurrency_10.png)

*Service Quotas 콘솔 — 적용된 계정 수준 할당량이 AWS 기본값(1,000)이 아닌 10으로 표시됨.*

![Lambda 스로틀 발생 그래프 — 최대 36건](docs/evidence/lambda_throttle_36.png)

*CloudWatch Throttles 지표 — 10,000건 전송 구간에서 스로틀이 최대 36건까지 발생함.*

![SQS 대기 메시지 수 그래프 — 소진 확인](docs/evidence/sqs_queue_drain.png)

*ApproximateNumberOfMessagesVisible — 전송 직후 잠깐 쌓였다가 완전히 0으로 소진됨.*

![DLQ 지표 — 전 항목 0](docs/evidence/dlq_zero_10k.png)

*guardrail-detection-dlq 지표 6종 — 전부 0으로, 스로틀링 발생에도 DLQ 이동이 없었음을 확인.*

![10,000건 규모 C1 체인 실제 탐지 로그](docs/evidence/c1_10k_detection_log.png)

*CloudWatch Logs — 10,000건 부하테스트 중 C1 체인 2세트가 각각 Critical로 발화하고 SNS 알림이 발행된 실제 로그.*

검증 범위는 "SQS 수신 이후"로 한정합니다 — CloudTrail→EventBridge 구간의 대량 트래픽 처리 능력은 이번 검증 범위 밖입니다. 자세한 측정 방법과 표본 크기 한계는 [`docs/AWS Control Plane Guardrail.md`](docs/AWS%20Control%20Plane%20Guardrail.md) 4장을 참고해주세요.

---

## Threat Intelligence Mapping

| 규칙 | 매핑 사례 | 시점 |
| --- | --- | --- |
| R1 | Crimson Collective (Rapid7 분석) | 2025년 10월 |
| R2 | AWSDoor / Stratus Red Team Trust Policy 백도어 기법 | 2025년 9월 |
| R3 | MITRE ATT&CK T1562.008, GuardDuty Stealth 탐지 | 지속 갱신되는 표준 기법 |
| R4 | 업계 전반 공통 취약점 카테고리 | - |
| R5 | Pegasus Airlines S3 노출 사고 | 2025년 5월 |
| R6 | AWS 공식 보안 블로그 암호화폐 채굴 캠페인 | 2025년 11월 |
| C1 | Crimson Collective + AWSDoor 공통 패턴 | 2025년 9~10월 |

R3와 R4는 특정 사례보다 업계 전반의 표준 패턴에 가깝다는 점을 그대로 명시했습니다 — 없는 사례를 억지로 짜맞추지 않았습니다. 자세한 내용은 [`docs/threat_intel_mapping.md`](docs/threat_intel_mapping.md) 참고.

---

## What I Learned

탐지 규칙은 이벤트명만 매칭해서는 정확도가 떨어지고, 실제 정책·요청 파라미터를 분석해야 위험도를 제대로 구분할 수 있다는 것을 확인했습니다. 특히 C1 상관분석을 설계하면서, 상관분석이 실패하는 상황까지 가정하고 단독 규칙을 안전망으로 남겨두는 것이 왜 중요한지 체감했습니다.

부하테스트 과정에서는 계정의 실제 Lambda 동시성 한도를 우연히 발견하면서, "1만 건"이라는 숫자 자체보다 그 숫자가 계정의 실제 제약을 얼마나 넘어서는지가 부하테스트의 의미를 결정한다는 것을 배웠습니다. 또한 CloudWatch Logs Insights처럼 익숙한 도구도 결과 제한(10,000줄) 같은 제약이 있어, 측정 도구 자체의 한계를 먼저 파악해야 정확한 지표를 낼 수 있다는 점도 확인했습니다.

무엇보다, 검증 범위를 "SQS 수신 이후"로 정확히 한정하고 "유실 0건 보장" 같은 과장된 표현 대신 실제로 확인한 것과 확인하지 못한 것을 구분해서 기록하는 습관이, 실제 운영 환경에 적용할 때 신뢰할 수 있는 문서를 만드는 데 더 중요하다는 것을 배웠습니다.

---

## Links

- Report: [`docs/AWS Control Plane Guardrail.md`](docs/AWS%20Control%20Plane%20Guardrail.md) / [`docs/AWS Control Plane Guardrail.docx`](docs/AWS%20Control%20Plane%20Guardrail.docx)
- Threat Intelligence Mapping: [`docs/threat_intel_mapping.md`](docs/threat_intel_mapping.md)
