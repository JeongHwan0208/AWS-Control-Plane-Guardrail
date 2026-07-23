# AWS Control Plane Guardrail

CloudTrail 관리 이벤트를 입력받아 IAM 권한 상승, Role Trust Policy 백도어, 감사 체계 무력화, 외부 공개 보호 설정 약화, 비정상 컴퓨팅 자원 요청을 탐지하고, SQS 기반 재시도·DLQ·멱등성과 DynamoDB TTL 기반 시간 상관분석을 통해 대량 트래픽과 장애 상황에서도 이벤트 유실 없이 처리되는지 검증한 서버리스 Detection-as-Code 엔진.

개인 포트폴리오 프로젝트. 자세한 내용은 [`docs/final_report.md`](docs/final_report.md) (또는 `.docx`) 참고.

## 아키텍처

```

## 탐지 규칙

| 규칙 | 내용 |
|---|---|
| R1 | 고위험 관리자 정책 연결 (자가부여 Critical / 타인부여 High) |
| R2 | Role Trust Policy 백도어 (허용 목록 외 외부 계정) |
| R3 | 감사 체계 무력화 (StopLogging / DeleteTrail) |
| R4 | Security Group 위험 포트 전체 공개 |
| R5 | S3 Public Access 보호 설정 약화 |
| R6 | 비정상 컴퓨팅 자원 요청 (정찰 패턴) |
| C1 | 자격증명 지속성 확보 체인 (MFA 비활성화 → AccessKey 발급 → 관리자 정책 연결, 10분 내 연쇄) |

## 폴더 구조

```
guardrail/
├── lambda/          # Detection Lambda 실제 소스 (Python 3.12)
├── load-test/       # 부하테스트 이벤트 생성/전송/지연시간 분석 스크립트
└── docs/            # 최종 보고서, 위협 인텔리전스 매핑, 아키텍처 다이어그램
```

`load-test/` 스크립트가 생성하는 합성 이벤트(`*.jsonl`)는 용량이 크고 재생성 가능한 산출물이라 저장소에는 포함하지 않았다 — `generate_events.py` / `generate_events_10k.py`를 실행하면 로컬에 다시 만들어진다.

## 검증 결과 요약

- R1, C1, Watchdog: 실제 AWS 환경에서 공격 행위를 재현해 검증 (R2~R5는 인프라 훼손 위험으로 합성 이벤트만 사용)
- 부하테스트: 10,000건 규모(계획서 비율 정상99%/Medium0.7%/High0.2%/Critical0.1%), 단독 위험 이벤트 탐지율 98/98, C1 MTTD 평균 10.6초, DLQ 이동 0건
- 계정 Lambda 동시 실행 한도(10)를 실제로 초과하는 스로틀링 상황에서도 유실 없이 처리됨을 확인
- 검증 범위는 "SQS 수신 이후"로 한정 — CloudTrail→EventBridge 구간은 이번 프로젝트 범위 밖
