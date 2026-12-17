# Lộ trình V2 — Domain & URL Analyzer

Module này độc lập với BamiBERT và chỉ phân tích chuỗi offline. Mã V1 trong
`analyzer.py` vẫn là lõi: IDNA, PSL, ICU skeleton, OSA, tín hiệu cấu trúc.
Không gửi DNS/HTTP tới URL cần phân tích.

## Bước 1 — Cố định dữ liệu và nguồn gốc

`data/tranco.csv` là **mức phổ biến**, không phải allowlist. `data/protected_domains.json`
là tập thương hiệu/đơn vị bảo vệ, không phải tập URL an toàn. Mỗi domain ở đó
cần có bằng chứng chính thức và ngày xác minh do người nghiên cứu lưu riêng;
không suy ra tính chính thức chỉ từ Tranco hoặc từ nhãn `target` của PhishTank.
Các tệp `data/phishtank.csv`, `data/openphish.txt`, `data/urlhaus.csv` là
snapshot blacklist. Giữ tên nguồn, ngày snapshot, SHA-256, giấy phép/điều khoản,
và số bản ghi. Trước mỗi thực nghiệm, cố định bản sao của cả bốn nguồn, PSL,
phiên bản thư viện và file tham chiếu. Không tự động thay đổi dữ liệu giữa hai
lần chạy của cùng một thí nghiệm.

PhishTank chỉ nạp bản ghi `verified=yes`, `online=yes` khi có các cột đó;
URLhaus chỉ nạp `URL_status=online` khi cột tồn tại. OpenPhish không có trạng
thái ở định dạng TXT. Bản ghi cũ không đồng nghĩa URL hiện vẫn độc hại.

## Bước 2 — Phân tích URL/hostname

`Analyzer.host()` chuẩn hóa IDNA UTS #46, giải mã Punycode, rồi dùng snapshot
Public Suffix List để tìm registrable domain. Phải so sánh domain đăng ký
thực (`example.co.uk`), không cắt bằng dấu chấm cuối cùng. Private suffix
được tính đến; không biết suffix thì ghi tín hiệu, không tự đoán ranh giới.
`urlsplit()` chỉ phân tích văn bản, không truy cập đích. Kết quả không chứa
path, query hoặc thông tin đăng nhập gốc.

## Bước 3 — Phát hiện giả mạo

* UTS #39/ICU skeleton tìm Unicode confusable giữa Latin, Greek, Cyrillic và
  một số dạng ASCII như `rn/m`. `mixed_script` là tín hiệu phụ, không kết luận
  độc hại khi chỉ thấy IDN.
* OSA đo số phép thêm, xóa, thay thế, đảo cặp kề nhau. Chỉ những ứng viên từ
  deletion index mới đi qua phép đo OSA chính xác. Index giúp tránh quét tuần tự
  toàn bộ domain bảo vệ cho mỗi URL; khớp skeleton và label dùng hash map.
* So khớp label ở TLD khác, brand ở rìa label, hoặc domain bảo vệ nằm trong
  subdomain. Đây là heuristic: cần khảo sát trường hợp đa thương hiệu, từ phổ
  biến và domain hợp lệ khác TLD để giảm false positive.

## Bước 4 — Reputation và tổng hợp nguy cơ

Hash map tra khớp URL chuẩn hóa, registrable domain và rank Tranco. Khớp
**URL chính xác** trong blacklist là `High Risk`; cùng registrable domain
nhưng URL khác chỉ là `Suspicious` cần kiểm tra, vì hosting chia sẻ và nội dung
khác đường dẫn có thể vô hại. Tranco chỉ tạo tín hiệu `info`.

`risk_score` là tổng trọng số heuristic theo nhóm reputation, brand, script,
structure; lấy tối đa trong từng nhóm để giảm đếm lặp tín hiệu tương quan.
Nó **không phải xác suất phishing** và hiện không quyết định `risk_level`.
Chỉ hiệu chỉnh trọng số/ngưỡng trên tập calibration có nhãn, rồi khóa trước
khi dùng tập evaluation độc lập. Không coi `No Signal` là an toàn.

## Bước 5 — Cập nhật snapshot định kỳ

Theo lịch do người vận hành đặt (ví dụ hàng tuần), tải nguồn công khai bằng
công cụ cập nhật dữ liệu **riêng**, từ trang chính thức, không từ URL đang
phân tích. Kiểm tra schema, nguồn, ngày và hash; nạp thử một thư mục staging
bằng `snapshot_manifest.py --data-dir staging_dir` trước khi chuyển CLI `--data-dir`
sang snapshot mới. Lưu snapshot cũ để tái lập và rollback. Không thay file
đang được tiến trình phân tích sử dụng. Nếu nguồn đổi định dạng, từ chối
snapshot và sửa bộ nạp có kiểm thử trước. V2 hiện chưa có scheduler/downloader;
đó là tác vụ triển khai vận hành, không được giả định đã hoàn thành.

```powershell
& '.\.venv\Scripts\python.exe' snapshot_manifest.py --data-dir data
```

Manifest in SHA-256, số bản ghi đã nạp, số bản ghi lỗi và backend Unicode/PSL;
lưu kết quả này cùng báo cáo thực nghiệm.

## Bước 6 — Đánh giá độc lập

Chuẩn bị CSV `url,label` với `label=1` là phishing, `0` là benign. Phân tách
theo **thời gian, domain/chiến dịch, nguồn**; không để cùng URL hoặc các biến
thể cùng chiến dịch vừa nằm trong blacklist huấn luyện/tham chiếu vừa nằm ở
tập test nếu muốn đo năng lực tổng quát hóa. Ghi riêng kết quả có/không có
`blacklist_url_match` và theo nhóm homograph, typo, combo, TLD, subdomain.
Lấy benign từ nhiều nguồn hợp lệ (kể cả IDN và URL có cấu trúc khác thường),
không lấy Tranco làm nhãn benign. Xác minh nhãn thủ công hoặc từ nguồn độc lập.

```powershell
& '.\.venv\Scripts\python.exe' evaluate.py --cases heldout.csv --threshold Suspicious
& '.\.venv\Scripts\python.exe' -m unittest discover -s tests -v
```

`evaluate.py` trả confusion matrix, Accuracy, Precision, Recall, F1, FPR,
thời gian nạp dữ liệu, tổng thời gian phân tích và trung bình mỗi URL hợp lệ.
Mẫu không phân tích được được đếm riêng; mẫu số metric chỉ gồm URL hợp lệ.
Nếu mẫu số bằng 0, metric là `null`. Thời gian nạp và phân tích được tách để
không che chi phí khởi động của Tranco 1M. Nên lặp nhiều lần trên cùng CPU và
báo median, phiên bản Python, RAM, số mẫu.

`tests/calibration_cases.json` và `tests/evaluation_cases.json` hiện chỉ là
**fixture chức năng nhỏ, không phải tập đánh giá thực tế độc lập**; tên file
không chứng minh tính độc lập. Không công bố Accuracy/F1 từ các fixture đó.

## Cơ sở kỹ thuật

* Unicode UTS #39: <https://www.unicode.org/reports/tr39/>
* IDNA (RFC 5890–5895): <https://www.rfc-editor.org/rfc/rfc5890>
* Public Suffix List: <https://publicsuffix.org/>
* Tranco: <https://tranco-list.eu/>
* PhishTank: <https://phishtank.org/>
* OpenPhish: <https://openphish.com/>
* URLhaus: <https://urlhaus.abuse.ch/>
