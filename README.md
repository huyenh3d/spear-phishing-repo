# Spear Phishing Detector — BamiBERT 3 lớp

## Backend (PowerShell)

```powershell
cd D:\SP\spear-phishing-mvp\backend
# Nếu chưa có môi trường: py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn main_bamibert:app --host 127.0.0.1 --port 8000
```

Model được tải offline từ `backend/models/bamibert_3class_7features_3epochs/model/`.
Cấu hình tiền xử lý lấy từ `experiment.json`. Mặc định CPU; có thể đặt
`$env:BAMIBERT_DEVICE = "cuda"` nếu đã có PyTorch/CUDA phù hợp.
Kiểm tra http://127.0.0.1:8000/health và http://127.0.0.1:8000/docs.
`main:app` vẫn là bản MOCK cũ; không dùng để chạy model thật.
`main_bamibert_debug:app` là alias của backend mới, không còn xử lý hai tầng.

## Chrome

1. Mở `chrome://extensions`, bật Developer mode.
2. Load unpacked thư mục `extension`, hoặc Reload extension đã cài.
3. Tải lại Gmail và mở rộng email để phân tích.

## Đầu vào và kết quả

- Giữ payload DOM: `sender.name`, `sender.email`, `recipients.to`, `subject`, `body`, `urls`, `attachments`.
- Backend chuyển thành 7 chuỗi. Danh sách người nhận, URL đã chuẩn hóa và tên tệp được nối bằng dấu cách. Notebook không chứa quy trình tạo các ô CSV danh sách; cần dữ liệu CSV gốc nếu muốn đối chiếu dấu phân cách tuyệt đối.
- Trước khi tokenize, URL được rút thành `http(s)://hostname` (hostname chữ thường, giữ subdomain, bỏ path/port/query/fragment), rồi loại trùng và giữ thứ tự xuất hiện đầu tiên. HTTP và HTTPS là hai giá trị khác nhau. URL không hợp lệ hoặc không phải HTTP(S) bị bỏ. Payload gốc không bị thay đổi và không truy cập URL. Đây là thay đổi so với tiền xử lý huấn luyện, cần đánh giá lại chất lượng trên dữ liệu thực tế.
- Thứ tự: `[FROM_NAME] [SENDER_EMAIL] [TO] [SUBJECT] [URLS] [ATTACHMENTS] [BODY]`.
- Chuẩn hóa NFC và khoảng trắng; che URL/email/domain trong subject/body; không che metadata. Trường rỗng dùng `[EMPTY]`.
- Tokenizer cắt tối đa 2048 token, giống notebook.
- Dự đoán bằng argmax softmax trên 3 lớp: `legit`, `phishing`, `spear_phishing`.
- `class_scores`: softmax mỗi lớp; `risk_score`: 100 × (phishing + spear_phishing), chưa hiệu chỉnh.
- DOM lấy tối đa 20.000 ký tự nội dung, 50 URL, 30 tên tệp. Không đọc nội dung tệp đính kèm; To có thể thiếu khi Gmail ẩn chi tiết.
- Payload được ghi vào Console Gmail; backend mới không ghi nội dung email ra log. Domain chỉ được trích xuất để hiển thị, không đối chiếu với các tệp trong `domain_url_analyzer_v1/data/`.
"# spear-phishing" 
