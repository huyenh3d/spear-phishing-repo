
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="Spear Phishing MVP - MOCK")


class FlexibleModel(BaseModel):
    # Không bỏ các metadata mới gửi từ extension
    model_config = ConfigDict(extra="allow")


class Sender(FlexibleModel):
    name: str = ""
    email: str = ""
    domain: Optional[str] = None


class Recipients(FlexibleModel):
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)


class Link(FlexibleModel):
    text: str = ""
    href: str = ""


class Authentication(FlexibleModel):
    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None


class EmailPayload(FlexibleModel):
    message_id: Optional[str] = None
    date: Optional[str] = None

    sender: Sender
    recipients: Recipients = Field(default_factory=Recipients)

    reply_to: Optional[str] = None
    return_path: Optional[str] = None

    subject: str = ""
    body: str = ""
    body_html: Optional[str] = None

    urls: list[Link] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)

    authentication: Authentication = Field(
        default_factory=Authentication
    )

    extraction_method: str = "unknown"


# Bật True nếu muốn lưu email vào file JSONL.
# Chỉ bật với dữ liệu bạn được phép lưu trữ.
SAVE_EMAILS = False

LOG_PATH = (
    Path(__file__).parent / "logs" / "emails.jsonl"
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model": "mock-v1"
    }


@app.post("/predict")
def predict(email: EmailPayload):

    # Lấy toàn bộ JSON đã nhận, gồm các trường bổ sung
    email_data = email.model_dump(mode="json")

    print("\n========== EMAIL RECEIVED ==========")

    print(
        json.dumps(
            email_data,
            ensure_ascii=False,
            indent=2
        )
    )

    print("====================================\n")

    # Lưu dữ liệu nếu được bật
    if SAVE_EMAILS:
        LOG_PATH.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        record = {
            "received_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "email": email_data
        }

        with LOG_PATH.open(
            "a",
            encoding="utf-8"
        ) as f:
            f.write(
                json.dumps(
                    record,
                    ensure_ascii=False
                ) + "\n"
            )

    # ======================================
    # MOCK CLASSIFIER
    # ======================================

    text = f"{email.subject} {email.body}".lower()

    score = 5
    reasons = []

    keywords = (
        "mật khẩu",
        "password",
        "otp",
        "xác minh tài khoản",
        "verify your account"
    )

    for phrase in keywords:
        if phrase in text:
            score += 35
            reasons.append(
                f"Phát hiện cụm từ cần kiểm tra: {phrase}"
            )
            break

    urgent_words = (
        "khẩn cấp",
        "ngay lập tức",
        "urgent",
        "immediately"
    )

    for phrase in urgent_words:
        if phrase in text:
            score += 20
            reasons.append(
                "Có từ ngữ thúc giục hành động"
            )
            break

    if email.urls:
        score += 10
        reasons.append(
            f"Email có {len(email.urls)} đường dẫn; "
            "cần xác minh đích đến"
        )

    if email.sender.email.lower().endswith(
        "@example-phishing.test"
    ):
        score += 60
        reasons.append(
            "Tên miền thử nghiệm đã định nghĩa trước"
        )

    score = min(100, score)

    label = (
        "suspicious" if score >= 40 else "legit"
    )

    if not reasons:
        reasons.append(
            "Không khớp các quy tắc thử nghiệm hiện tại"
        )

    result = {
        "label": label,
        "risk_score": score,
        "reasons": reasons,
        "model_version": "mock-v1"
    }

    print(
        "[MOCK RESULT]",
        json.dumps(result, ensure_ascii=False)
    )

    return result
