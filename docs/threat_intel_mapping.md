# AWS Control Plane Guardrail — 위협 인텔리전스 매핑

> 각 탐지 규칙(R1~R6, C1)을 2025~2026년 실제 보고된 클라우드 침해 사례와 매핑한 문서.
> 목적: "이 규칙이 왜 이 시점에 필요한가"를 최신 공격 사례로 뒷받침하고, 규칙이 실제로
> 커버하는 범위와 커버하지 못하는 부분(한계)을 명확히 한다.

---

## R1 — 고위험 관리자 정책 연결 (AttachUserPolicy / AttachRolePolicy)

**매핑 사례: Crimson Collective (Rapid7 분석, 2025년 10월)**

Red Hat GitLab 침해(570GB 유출)로 처음 알려진 위협 그룹 Crimson Collective가, 이후 AWS 환경을
직접 겨냥한 캠페인을 벌였다. TruffleHog로 유출된 장기 액세스 키를 스캔해서 찾아낸 뒤,
`CreateUser` → `CreateLoginProfile` → `CreateAccessKey`로 새 IAM 사용자를 만들고,
`AttachUserPolicy`로 `AdministratorAccess`를 붙여 완전한 관리자 권한을 확보했다. 권한 상승이
바로 안 되는 환경에서는 `SimulatePrincipalPolicy`로 기존 권한 경계를 먼저 탐색했다.

**규칙 대응 방식**: R1은 `AttachUserPolicy`/`AttachRolePolicy`/`AddUserToGroup` 이벤트에서
`AdministratorAccess` 정책 연결을 즉시 판정하며, 특히 "실행자==대상"(자가부여)과
"실행자≠대상"(타인 부여)을 구분해 심각도를 다르게 매긴다. Crimson Collective 사례는 공격자가
직접 만든 새 사용자에게 정책을 부여하는 "타인 부여" 패턴과 정확히 일치 — R1의 High 판정
케이스에 해당한다.

**한계**: `AdministratorAccess` 외 관리자급에 가까운 다른 정책(`PowerUserAccess` 등)은
현재 판정 대상이 아님. `SimulatePrincipalPolicy`처럼 권한을 "확인만" 하는 정찰 행위는
R1이 아예 보지 않음 (읽기 전용 API라 관리 이벤트 필터에서 제외됨).

---

## R2 — Role Trust Policy 백도어 (UpdateAssumeRolePolicy)

**매핑 사례: AWSDoor / Trust Policy 백도어 기법 (RiskInsight, 2025년 9월)**

AWSDoor라는 이름으로 정리된 IAM 기반 지속성 확보 기법 모음에서, 공격자가 기존 Role의
Trust Policy를 수정해 공격자 소유의 외부 AWS 계정을 Principal로 몰래 추가하는 패턴이
핵심 기법 중 하나로 제시됐다. 이렇게 하면 원래 계정의 자격증명이 회수돼도, 공격자는
외부 계정에서 언제든 그 Role을 다시 가져다 쓸 수 있다. 같은 기법이 Stratus Red Team의
공개 공격 시뮬레이션에도 "Backdoor an IAM Role"이라는 이름으로 등록돼 있고, 실제
`UpdateAssumeRolePolicy` 이벤트 예시(`Principal.AWS`에 임의 외부 계정 번호)를 그대로 제공한다.

**규칙 대응 방식**: R2는 정확히 이 패턴 — Trust Policy의 `Principal`이 허용 목록에 없는
외부 계정이거나 `*`(전체 공개)인 경우를 Critical로 판정한다. 우리 프로젝트의 합성 이벤트
테스트 데이터도 이 실제 공격 기법의 이벤트 구조를 그대로 재현한 것이었다.

**한계**: 허용된 외부 계정 목록(`ALLOWED_EXTERNAL_ACCOUNT_IDS`)이 현재 빈 리스트라, 정당한
크로스 계정 접근(예: CI/CD 파이프라인)까지 전부 Critical로 잡을 수 있음 — 실제 운영 환경
적용 시 이 목록을 반드시 채워야 함.

---

## R3 — 감사 체계 무력화 (StopLogging / DeleteTrail)

**매핑 사례: MITRE ATT&CK T1562.008 (Disable or Modify Cloud Logs), GuardDuty
`Stealth:IAMUser/CloudTrailLoggingDisabled`**

CloudTrail 로깅을 끄거나 삭제해서 이후 행위를 은폐하는 것은 MITRE ATT&CK에 별도
기법(T1562.008)으로 등록될 만큼 보편적인 방어 회피 수법이다. AWS GuardDuty도 이 패턴을
전용 탐지 항목(`Stealth:IAMUser/CloudTrailLoggingDisabled`)으로 다룰 만큼 흔하다. 최근에는
`StopLogging`/`DeleteTrail`처럼 눈에 띄는 API 대신, 리소스 기반 정책 삭제나 이벤트
셀렉터 변경처럼 덜 알려진 API로 로깅을 약화시키는 더 은밀한 변형 기법도 연구되고 있다
(Abstract Security, 2026년 4월).

**규칙 대응 방식**: R3는 가장 흔하고 확실한 두 API(`StopLogging`, `DeleteTrail`)를
무조건 Critical로 즉시 판정한다 — 이 두 이벤트가 정상적인 운영 상황에서 발생할 이유가
거의 없기 때문에 별도 조건 없이 최고 위험도를 매기는 설계다.

**한계**: 앞서 언급한 "덜 알려진 API로 로깅을 약화시키는" 변형 기법(예: `PutEventSelectors`로
관리 이벤트 범위 축소, 리소스 정책 삭제)은 R3가 전혀 못 잡음 — 이건 실제로 최근(2026년)에
문서화된 최신 회피 기법이라, 향후 확장 시 우선 고려 대상으로 남겨둔다.

---

## R4 — Security Group 위험 포트 전체 공개 (AuthorizeSecurityGroupIngress)

SSH(22)/RDP(3389) 같은 관리 포트를 `0.0.0.0/0`으로 여는 것은 랜섬웨어·크립토재킹
캠페인의 초기 진입 경로로 CIS AWS Foundations Benchmark 등 거의 모든 클라우드 보안
표준에서 최우선으로 다루는 항목이다. 특정 단일 침해 사례보다는, 업계 전반에서
"가장 흔하고 예방 가능한 설정 오류"로 반복 지적되는 카테고리에 가깝다.

**규칙 대응 방식**: R4는 `0.0.0.0/0` 또는 `::/0`으로 열린 규칙 중 위험 포트
목록(22, 3389, 2375, 3306, 5432, 6379, 9200)에 해당하는 경우 판정하며, 80/443은
정상적인 공개 웹 서비스일 수 있어 의도적으로 제외한다.

**한계**: `ModifySecurityGroupRules`(기존 규칙 수정) API는 CloudTrail 요청 구조가
달라서(중첩 방식이 다름) 현재 지원 대상에서 빠져 있음 — `AuthorizeSecurityGroupIngress`
(신규 규칙 추가)만 커버.

---

## R5 — S3 Public Access Guardrail 약화 (PutPublicAccessBlock / PutBucketPolicy)

**매핑 사례: Pegasus Airlines S3 노출 사고 (2025년 5월경 보도)**

항공사의 S3 버킷이 오설정으로 공개돼 비행 항법 자료, 직원 개인정보, 평문 비밀번호가
포함된 소스코드까지 테라바이트 단위로 노출된 사례가 2025년 5월 보도됐다. 이런 유형의
사고는 침입이 아니라 순전히 설정 오류(Public Access Block 해제, 버킷 정책의 과도한
공개 범위)에서 비롯된다는 게 공통점이다.

**규칙 대응 방식**: R5는 Public Access Block의 4개 보호 항목이 전부/일부 해제되는 것과,
버킷 정책에 `Principal: "*"`(전체 공개)가 적용되는 것을 구분해서 심각도를 매긴다 — PAB
해제 자체는 즉시 공개를 의미하지 않으므로 High, 직접적인 전체 공개 정책 적용은 Critical로
차등 판정한다.

**한계**: "PAB가 약화된 이후에 공개 정책이 적용되면 단계 상승"하는 시간 연결 로직은 아직
없음(1차 버전은 단일 이벤트만 판단) — Phase 3(상관분석 확장) 대상으로 남겨둠. 레거시 API인
`PutBucketAcl`도 구조가 복잡해 미지원.

---

## R6 — 비정상 컴퓨팅 자원 요청 (정찰 패턴)

**매핑 사례: AWS 암호화폐 채굴 캠페인 (AWS 공식 보안 블로그, 2025년 11월 2일 GuardDuty 최초 탐지)**

AWS가 직접 공개한 사례로, 탈취된 IAM 자격증명을 가진 공격자가 계정 진입 직후 정찰 단계로
`GetServiceQuota`(EC2 한도 조회)를 호출하고, `RunInstances`를 `DryRun` 플래그로 실행해
실제 비용 발생 없이 권한을 사전 검증했다. 이후 오토스케일링 그룹·Lambda용 IAM 역할을
새로 만들고, ECS/EC2에 채굴 워크로드를 배포했다 — 초기 진입 후 채굴 시작까지 **10분**밖에
걸리지 않았다고 AWS는 밝혔다. 특히 `ModifyInstanceAttribute`로 인스턴스 종료 보호를
걸어 사고 대응을 방해하는 지속성 기법까지 관찰됐다.

**규칙 대응 방식**: R6은 이 정찰 시퀀스 중 `DryRun RunInstances`, `CreateRole`/
`CreateServiceLinkedRole`, `CreateFleet`을 개별 신호로 판정한다 — 정확히 이 실제 캠페인이
사용한 API들이다.

**한계**: 이게 R1~R5보다 미완성도가 가장 높은 규칙이다. 실제 캠페인의 핵심은
"`GetServiceQuota` → `DryRun RunInstances`(여러 번) → `CreateRole`"이 짧은 시간에
연쇄로 일어난다는 시퀀스 자체인데, 지금은 그 연결이 없어 각 이벤트를 단독으로만 Low~Medium
수준으로 기록한다. `GetServiceQuota`는 너무 흔한 조회라 판정 대상에서 아예 제외했고,
`ModifyInstanceAttribute`(종료 보호 설정)도 현재 탐지 대상이 아니다 — 이 두 가지가
R6의 다음 확장 우선순위.

---

## C1 — 자격증명 지속성 확보 체인 (DeactivateMFADevice → CreateAccessKey → AttachUserPolicy)

**매핑 사례: Crimson Collective + AWSDoor의 공통 패턴**

Crimson Collective는 새 IAM 사용자·액세스 키를 만들어 원본 자격증명이 회수돼도 계속
접근할 수 있게 지속성을 확보했고, AWSDoor 연구에서도 "기존 IAM 사용자에 AccessKey를
주입"하는 것이 핵심 지속성 기법 중 하나로 분류된다. 두 사례 모두 "권한 상승"과
"지속성 확보"가 분리된 여러 API 호출로 이뤄진다는 공통점이 있다 — 각 API 하나만
보면 정상적인 운영 행위와 구분이 안 된다.

**규칙 대응 방식**: C1은 이 사례들에서 착안해, 개별로는 정상일 수 있는 세 이벤트
(MFA 비활성화 → 액세스 키 발급 → 관리자 정책 연결)가 동일 대상에게 10분 내에 연쇄로
일어나는 것을 Critical로 판정한다. 단독 규칙(R1, R6)이 이미 각 단계를 Low~High로 개별
포착하고 있어서, C1이 실패해도 안전망이 있다는 게 설계 원칙이다.

**한계**: `CreateAccessKey` 단독 발생(Stage2만 있고 Stage1 없음)은 알려진 탐지
공백으로 남겨둠 — 셀프 발급 액세스 키 남용이 MFA 비활성화 없이 이뤄지는 경우 C1은
아무 신호도 못 준다 (R6의 매우 약한 Low 신호만 있음).

---

## 종합 — 최신성 요약

| 규칙 | 매핑 사례 | 사례 시점 |
|---|---|---|
| R1 | Crimson Collective | 2025년 10월 |
| R2 | AWSDoor / Trust Policy 백도어 | 2025년 9월 |
| R3 | MITRE ATT&CK T1562.008 / GuardDuty Stealth 탐지 | 지속 갱신 |
| R4 | 업계 전반 공통 패턴 (특정 단일 사례 아님) | - |
| R5 | Pegasus Airlines S3 노출 사고 | 2025년 5월 |
| R6 | AWS 암호화폐 채굴 캠페인 (AWS 공식 발표) | 2025년 11월 |
| C1 | Crimson Collective + AWSDoor 공통 패턴 | 2025년 9~10월 |

R1, R2, R5, R6, C1은 2025년 하반기에 보고된 구체적 사례로 뒷받침되고, R3는 시점이
특정된 단일 사례보다는 MITRE ATT&CK/GuardDuty에 표준 기법으로 등재될 만큼 보편적인
패턴이며, R4는 특정 사례를 지목하기보다 업계 전반의 공통 취약점 카테고리에 가깝다는
점을 그대로 명시했다 — 없는 사례를 억지로 짜맞추지 않았다.
