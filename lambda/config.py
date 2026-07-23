# 보호 대상 / 허용 목록 — 나중에 JSON 설정 파일이나 DynamoDB로 옮길 예정
PROTECTED_ROLES = []  # 예: "OrganizationAccountAccessRole"
ALLOWED_EXTERNAL_ACCOUNT_IDS = []  # 예: "111122223333"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
DANGEROUS_PORTS = {22, 3389, 2375, 3306, 5432, 6379, 9200}
# 멱등성 체크용 DynamoDB 테이블
IDEMPOTENCY_TABLE_NAME = "guardrail-idempotency"
IDEMPOTENCY_TTL_SECONDS = 86400  # 24시간

CORRELATION_TABLE_NAME = "guardrail-correlation"
CORRELATION_WINDOW_SECONDS = 600  # 10분

SNS_TOPIC_ARN = "arn:aws:sns:ap-northeast-2:568256617002:guardrail-detection-alerts"