def normalize_event(raw_event):
    """EventBridge를 통해 전달된 CloudTrail 이벤트를 공통 객체로 변환한다."""
    detail = raw_event.get("detail", {})
    user_identity = detail.get("userIdentity", {})

    return {
        "event_id": detail.get("eventID"),
        "event_time": detail.get("eventTime"),
        "account_id": detail.get("recipientAccountId") or raw_event.get("account"),
        "region": detail.get("awsRegion") or raw_event.get("region"),
        "principal_arn": user_identity.get("arn"),
        "principal_type": user_identity.get("type"),
        "access_key_id": user_identity.get("accessKeyId"),
        "source_ip": detail.get("sourceIPAddress"),
        "event_source": detail.get("eventSource"),
        "event_name": detail.get("eventName"),
        "request_parameters": detail.get("requestParameters") or {},
        "resources": raw_event.get("resources", []),
    }